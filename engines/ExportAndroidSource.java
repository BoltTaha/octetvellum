import com.google.gson.Gson;
import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Map;
import java.util.Set;

class ExportAndroidSource {
    public static void main(String[] arguments) {
        String packagePrefix = arguments[0] + ".";
        Set<String> components = Set.of(arguments[1].split("\\n"));
        int namespaceLength = arguments[0].indexOf('.');
        String namespace = namespaceLength > 0 ? arguments[0].substring(0, namespaceLength + 1) : packagePrefix;
        var options = new JadxArgs();
        options.setInputFiles(Arrays.stream(arguments).skip(2).map(File::new).toList());
        options.setSkipResources(true);
        options.setThreadsCount(2);
        options.setUseImports(false);
        var json = new Gson();
        try (var jadx = new JadxDecompiler(options)) {
            jadx.load();
            var classes = new ArrayList<>(jadx.getClasses());
            classes.sort(Comparator.comparingInt((JavaClass value) -> {
                String name = value.getRawName();
                return components.contains(name) ? 0 : name.startsWith(packagePrefix) ? 1 : name.startsWith(namespace) ? 2 : 3;
            })
                .thenComparing(JavaClass::getRawName));
            int omitted = 0;
            int remaining = 2_000_000;
            int emitted = 0;
            for (var value : classes) {
                if (emitted >= 240 || remaining <= 0) {
                    omitted++;
                    continue;
                }
                try {
                    String code = value.getCode();
                    if (code == null || code.isBlank() || code.length() > Math.min(72_000, remaining)) {
                        omitted++;
                        continue;
                    }
                    System.out.println("OCTETVELLUM " + json.toJson(Map.of("name", value.getRawName(), "code", code)));
                    emitted++;
                    remaining -= code.length();
                } catch (RuntimeException error) {
                    omitted++;
                }
            }
            System.out.println("OCTETVELLUM " + json.toJson(Map.of("total", classes.size(), "omitted", omitted,
                "errors", jadx.getErrorsCount())));
        }
    }
}
