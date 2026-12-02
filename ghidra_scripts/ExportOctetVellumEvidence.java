// Export bounded static-analysis evidence. This script never runs the program.
//@category OctetVellum

import com.google.gson.GsonBuilder;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.ExternalReference;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.util.DefinedStringIterator;

import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class ExportOctetVellumEvidence extends HeadlessScript {
    private static final int MAX_FUNCTIONS = 180;
    private static final int MAX_INSTRUCTIONS = 1600;
    private static final int MAX_REFERENCES = 200;
    private static final int MAX_BLOCKS = 140;
    private static final int MAX_BLOCK_EDGES = 40;
    private static final int MAX_STRINGS = 1500;
    private static final int MAX_STRING_LENGTH = 768;
    private static final int MAX_STRING_SCAN = 2 * 1024 * 1024;
    private static final int MAX_DECOMPILE_CHARS = 18000;
    private static final long DECOMPILE_NANOS = 35_000_000_000L;
    private final Set<String> limitations = new LinkedHashSet<>();
    private int instructionsRemaining = 38000;
    private long decompileDeadline;

    @Override
    protected void run() throws Exception {
        if (currentProgram == null || getScriptArgs().length != 1) {
            throw new IllegalArgumentException("Evidence export requires an imported program and one output path");
        }
        boolean analysisTimedOut = analysisTimeoutOccurred();
        if (analysisTimedOut) {
            limitations.add("Ghidra auto-analysis timed out; extracted evidence is partial");
        }
        println("OCTETVELLUM_STAGE extraction_started");
        FunctionManager manager = currentProgram.getFunctionManager();
        BasicBlockModel model = new BasicBlockModel(currentProgram);
        List<Map<String, Object>> functions = new ArrayList<>();
        DecompInterface decompiler = new DecompInterface();
        boolean decompilerReady;
        try {
            decompiler.toggleCCode(true);
            decompiler.toggleSyntaxTree(false);
            decompileDeadline = System.nanoTime() + DECOMPILE_NANOS;
            decompilerReady = decompiler.openProgram(currentProgram);
            if (!decompilerReady) {
                limitations.add("Ghidra could not start its decompiler for this program");
            }
            FunctionIterator iterator = manager.getFunctions(true);
            while (iterator.hasNext() && functions.size() < MAX_FUNCTIONS) {
                monitor.checkCancelled();
                functions.add(readFunction(iterator.next(), manager, model, decompilerReady ? decompiler : null));
            }
            if (iterator.hasNext()) {
                limitations.add("Function export capped at " + MAX_FUNCTIONS + " entries");
            }
        }
        finally {
            decompiler.dispose();
        }
        List<Map<String, Object>> strings = readStrings(manager);
        Map<String, Object> evidence = object("schema_version", 1, "functions", functions,
            "strings", strings, "limitations", new ArrayList<>(limitations), "analysis_timed_out", analysisTimedOut,
            "decompiler_available", decompilerReady);
        try (Writer writer = Files.newBufferedWriter(Path.of(getScriptArgs()[0]), StandardCharsets.UTF_8)) {
            new GsonBuilder().serializeNulls().create().toJson(evidence, writer);
        }
        println("OCTETVELLUM_STAGE extraction_finished");
    }

    private Map<String, Object> readFunction(Function function, FunctionManager manager,
            BasicBlockModel model, DecompInterface decompiler) throws Exception {
        List<Map<String, Object>> instructions = new ArrayList<>();
        List<Map<String, Object>> references = new ArrayList<>();
        List<Map<String, Object>> calls = new ArrayList<>();
        InstructionIterator iterator = currentProgram.getListing().getInstructions(function.getBody(), true);
        while (iterator.hasNext() && instructions.size() < MAX_INSTRUCTIONS && instructionsRemaining > 0) {
            monitor.checkCancelled();
            Instruction instruction = iterator.next();
            Address address = instruction.getAddress();
            instructions.add(object("address", address.toString(), "text", truncate(instruction.toString(), 500)));
            instructionsRemaining--;
            for (Reference reference : instruction.getReferencesFrom()) {
                if (!reference.isMemoryReference() && !reference.isExternalReference()) {
                    continue;
                }
                if (references.size() < MAX_REFERENCES) {
                    references.add(referenceRow(reference));
                }
                else {
                    limitations.add("Outgoing references capped at " + MAX_REFERENCES + " per function");
                }
                if (reference.getReferenceType().isCall() ||
                        (instruction.getFlowType().isCall() && reference.getReferenceType().isData())) {
                    String name = resolveCall(reference, manager);
                    boolean directCallRef = reference.getReferenceType().isCall();
                    if (calls.size() < MAX_REFERENCES && (directCallRef || name != null)) {
                        calls.add(object("site", address.toString(), "target", reference.getToAddress().toString(),
                            "name", name, "kind", directCallRef ? "call_reference" : "resolved_indirect_call"));
                    }
                }
            }
        }
        if (iterator.hasNext()) {
            limitations.add("Disassembly truncated by per-function or total instruction limits");
        }

        List<Map<String, Object>> incoming = new ArrayList<>();
        ReferenceIterator targets = currentProgram.getReferenceManager().getReferencesTo(function.getEntryPoint());
        while (targets.hasNext() && incoming.size() < MAX_REFERENCES) {
            incoming.add(referenceRow(targets.next()));
        }
        if (targets.hasNext()) {
            limitations.add("Incoming references capped at " + MAX_REFERENCES + " per function");
        }

        String pseudocode = null;
        if (decompiler != null && System.nanoTime() < decompileDeadline) {
            DecompileResults result = decompiler.decompileFunction(function, 3, monitor);
            if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
                String code = result.getDecompiledFunction().getC();
                pseudocode = truncate(code, MAX_DECOMPILE_CHARS);
                if (code.length() > MAX_DECOMPILE_CHARS) {
                    limitations.add("Some pseudocode exceeded the per-function text limit");
                }
            }
            else {
                limitations.add("Pseudocode unavailable for one or more functions Ghidra could not decompile");
            }
        }
        else if (decompiler != null) {
            limitations.add("Pseudocode extraction stopped at its time budget");
        }
        return object("name", truncate(function.getName(), 512), "entry", function.getEntryPoint().toString(),
            "pseudocode", pseudocode, "instructions", instructions, "references", references,
            "incoming_references", incoming, "calls", calls, "blocks", readBlocks(function, model));
    }

    private List<Map<String, Object>> readBlocks(Function function, BasicBlockModel model) throws Exception {
        List<Map<String, Object>> blocks = new ArrayList<>();
        CodeBlockIterator iterator = model.getCodeBlocksContaining(function.getBody(), monitor);
        while (iterator.hasNext() && blocks.size() < MAX_BLOCKS) {
            CodeBlock block = iterator.next();
            List<String> successors = new ArrayList<>();
            CodeBlockReferenceIterator edges = block.getDestinations(monitor);
            while (edges.hasNext() && successors.size() < MAX_BLOCK_EDGES) {
                CodeBlockReference edge = edges.next();
                Address destination = edge.getDestinationAddress();
                if (destination != null && !edge.getFlowType().isCall() && function.getBody().contains(destination)) {
                    successors.add(destination.toString());
                }
            }
            if (edges.hasNext()) {
                limitations.add("Some control-flow block edges exceeded the export limit");
            }
            blocks.add(object("start", block.getFirstStartAddress().toString(),
                "end", block.getMaxAddress().toString(), "successors", successors));
        }
        if (iterator.hasNext()) {
            limitations.add("Control-flow block export capped at " + MAX_BLOCKS + " per function");
        }
        return blocks;
    }

    private String resolveCall(Reference reference, FunctionManager manager) {
        if (reference instanceof ExternalReference external) {
            return truncate(external.getLabel(), 512);
        }
        Address destination = reference.getToAddress();
        Function called = manager.getFunctionAt(destination);
        if (called != null) {
            Function resolved = called.isThunk() ? called.getThunkedFunction(true) : called;
            return truncate((resolved == null ? called : resolved).getName(), 512);
        }
        for (Reference next : currentProgram.getReferenceManager().getReferencesFrom(destination)) {
            if (next instanceof ExternalReference external) {
                return truncate(external.getLabel(), 512);
            }
        }
        Symbol symbol = currentProgram.getSymbolTable().getPrimarySymbol(destination);
        if (symbol != null && (reference.getReferenceType().isCall() || symbol.getName().startsWith("__imp_"))) {
            return truncate(symbol.getName(), 512);
        }
        return null;
    }

    private List<Map<String, Object>> readStrings(FunctionManager manager) throws Exception {
        List<Map<String, Object>> strings = new ArrayList<>();
        Set<Address> addresses = new LinkedHashSet<>();
        DefinedStringIterator defined = DefinedStringIterator.forProgram(currentProgram);
        while (defined.hasNext() && strings.size() < MAX_STRINGS) {
            monitor.checkCancelled();
            Data item = defined.next();
            if (item.getLength() <= MAX_STRING_LENGTH * 4 && item.getValue() instanceof String value && !value.isEmpty()) {
                strings.add(stringRow(item.getAddress(), value, "ghidra_defined", manager));
                addresses.add(item.getAddress());
            }
        }
        if (defined.hasNext()) {
            limitations.add("Embedded string export capped at " + MAX_STRINGS + " entries");
            return strings;
        }
        readRawStrings(manager, strings, addresses);
        return strings;
    }

    private void readRawStrings(FunctionManager manager, List<Map<String, Object>> strings,
            Set<Address> addresses) throws Exception {
        int remaining = MAX_STRING_SCAN;
        Listing listing = currentProgram.getListing();
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            if (!block.isInitialized() || block.isExecute() || !block.isRead()) {
                continue;
            }
            if (remaining <= 0 || strings.size() >= MAX_STRINGS) {
                limitations.add("The bounded ASCII scan did not cover all readable data blocks");
                break;
            }
            byte[] bytes = new byte[(int) Math.min(block.getSize(), remaining)];
            int read;
            try {
                read = block.getBytes(block.getStart(), bytes);
            }
            catch (MemoryAccessException error) {
                limitations.add("At least one readable data block could not be scanned for ASCII strings");
                remaining -= bytes.length;
                continue;
            }
            remaining -= read;
            if (read < block.getSize()) {
                limitations.add("The bounded ASCII scan did not cover all readable data blocks");
            }
            int start = 0;
            for (int index = 0; index < read && strings.size() < MAX_STRINGS; index++) {
                if ((index & 8191) == 0) {
                    monitor.checkCancelled();
                }
                int value = Byte.toUnsignedInt(bytes[index]);
                if (value >= 0x20 && value <= 0x7e) {
                    continue;
                }
                if (value == 0 && index - start >= 4 && index - start <= MAX_STRING_LENGTH) {
                    Address address = block.getStart().add(start);
                    Data existing = listing.getDefinedDataContaining(address);
                    if (!addresses.contains(address) && (existing == null || !existing.hasStringValue())) {
                        String raw = new String(bytes, start, index - start, StandardCharsets.US_ASCII);
                        strings.add(stringRow(address, raw, "bounded_ascii_scan", manager));
                        addresses.add(address);
                    }
                }
                start = index + 1;
            }
        }
        if (strings.size() >= MAX_STRINGS) {
            limitations.add("Embedded string export capped at " + MAX_STRINGS + " entries");
        }
    }

    private Map<String, Object> stringRow(Address address, String text, String origin, FunctionManager manager) {
        List<Map<String, Object>> references = new ArrayList<>();
        ReferenceIterator iterator = currentProgram.getReferenceManager().getReferencesTo(address);
        while (iterator.hasNext() && references.size() < MAX_REFERENCES) {
            Reference reference = iterator.next();
            Function function = manager.getFunctionContaining(reference.getFromAddress());
            references.add(object("from", reference.getFromAddress().toString(),
                "function", function == null ? null : truncate(function.getName(), 512),
                "entry", function == null ? null : function.getEntryPoint().toString()));
        }
        if (iterator.hasNext()) {
            limitations.add("String references capped at " + MAX_REFERENCES + " per string");
        }
        return object("address", address.toString(), "text", truncate(text, MAX_STRING_LENGTH),
            "origin", origin, "references", references);
    }

    private static Map<String, Object> referenceRow(Reference reference) {
        return object("from", reference.getFromAddress().toString(), "to", reference.getToAddress().toString(),
            "type", reference.getReferenceType().toString());
    }

    private static Map<String, Object> object(Object... entries) {
        Map<String, Object> row = new LinkedHashMap<>();
        for (int index = 0; index < entries.length; index += 2) {
            row.put((String) entries[index], entries[index + 1]);
        }
        return row;
    }

    private static String truncate(String text, int limit) {
        if (text == null || text.length() <= limit) {
            return text;
        }
        return text.substring(0, limit);
    }
}
