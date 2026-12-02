#include <stddef.h>

#if defined(OCTETVELLUM_FREESTANDING_PE)
__declspec(dllimport) char *strcpy(char *destination, const char *source);
__declspec(dllimport) int strcmp(const char *left, const char *right);
__declspec(dllimport) int puts(const char *text);
__declspec(dllimport) int rand(void);
__declspec(dllimport) void ExitProcess(unsigned int code);
__declspec(dllimport) long BCryptGenRandom(void *provider, unsigned char *output,
                                         unsigned long size, unsigned long flags);
#elif defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#else
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#endif

#define NOINLINE __attribute__((noinline))

static const char *volatile sample_banner = "OctetVellum classroom fixture";
static volatile unsigned int observed;

#if DEMO_VARIANT == 0
int MD5(const unsigned char *input, size_t length, unsigned char digest[16]);
static const char auth_fixture[] = "password=classroom_dummy_42";
static const char diagnostic_fixture[] = "private_api_key=demo-00000000-CLASSROOM-SYNTHETIC";

NOINLINE static int verify_password(const char *input)
{
    return strcmp(input, auth_fixture) == 0;
}

/* Callers supply a fixed classroom string. The routine shows the unbounded API pattern. */
NOINLINE static unsigned char copy_user_input(const char *input)
{
    char scratch[16];
    strcpy(scratch, input);
    return (unsigned char)scratch[0];
}

NOINLINE static unsigned int hash_password_md5(const char *input, size_t length)
{
    unsigned char digest[16];
    return MD5((const unsigned char *)input, length, digest) ? digest[0] : 0;
}

NOINLINE static unsigned int make_session_token(void)
{
    return (unsigned int)rand();
}

NOINLINE static void print_demo_diagnostics(void)
{
    puts(diagnostic_fixture);
}
#else
NOINLINE static unsigned char copy_fixture_label(const char *input)
{
    char scratch[16];
    size_t index = 0;
    while (index + 1 < sizeof(scratch) && input[index] != '\0') {
        scratch[index] = input[index];
        index++;
    }
    scratch[index] = '\0';
    return (unsigned char)scratch[0];
}

NOINLINE static int label_matches(const char *input)
{
    return strcmp(input, "mode=classroom") == 0;
}

NOINLINE static int make_session_token(unsigned int *token)
{
#if defined(_WIN32) || defined(OCTETVELLUM_FREESTANDING_PE)
    const unsigned long use_system_preferred_rng = 2;
    return BCryptGenRandom(NULL, (unsigned char *)token, sizeof(*token),
                           use_system_preferred_rng) == 0;
#else
    return getrandom(token, sizeof(*token), 0) == (ssize_t)sizeof(*token);
#endif
}

#if DEMO_VARIANT == 2
static const char unused_credential_label[] = "password=unused_example_label";

NOINLINE static unsigned int roll_dice(void)
{
    return 1U + (unsigned int)rand() % 6U;
}

NOINLINE static void print_demo_notes(void)
{
    puts("MD5 is a historical algorithm mentioned in this lesson.");
    puts(unused_credential_label);
}
#endif
#endif

NOINLINE static int classroom_run(void)
{
    puts(sample_banner);
#if DEMO_VARIANT == 0
    static const char demo_input[] = "lesson";
    observed = copy_user_input(demo_input);
    observed ^= (unsigned int)verify_password(demo_input);
    observed ^= hash_password_md5(demo_input, sizeof(demo_input) - 1);
    observed ^= make_session_token();
    print_demo_diagnostics();
#else
    unsigned int token = 0;
    observed = copy_fixture_label("lesson");
    observed ^= (unsigned int)label_matches("mode=classroom");
    if (make_session_token(&token)) {
        observed ^= token;
    }
#if DEMO_VARIANT == 2
    observed ^= roll_dice();
    print_demo_notes();
#endif
#endif
    return 0;
}

#if defined(OCTETVELLUM_FREESTANDING_PE)
void classroom_pe_entry(void)
{
    ExitProcess((unsigned int)classroom_run());
}
#else
int main(void)
{
    return classroom_run();
}
#endif
