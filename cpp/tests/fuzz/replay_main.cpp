/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

// Stands in for libFuzzer where its runtime is missing: runs each input file,
// or each file in a directory, and with FUZZ_MUTATE_RUNS=n also n random
// mutations of each. An input that crashes, or runs past FUZZ_TIMEOUT seconds
// (10 unless set, 0 for none), is written to crash-input.

#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
extern "C" __attribute__((weak)) int LLVMFuzzerInitialize(int *argc, char ***argv);
extern "C" __attribute__((weak)) void __sanitizer_set_death_callback(void (*callback)(void));
extern "C" __attribute__((weak)) void __sanitizer_print_stack_trace();

static const uint8_t *current_data;
static size_t current_size;
static unsigned timeout_seconds{10};

static void writeCrashInput()
{
    const int fd = open("crash-input", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        (void)!write(fd, current_data, current_size);
        close(fd);
    }
}

static void onCrash(int sig)
{
    writeCrashInput();
    signal(sig, SIG_DFL);
    raise(sig);
}

static void onTimeout(int)
{
    static const char message[] = "input timed out\n";
    (void)!write(STDERR_FILENO, message, sizeof(message) - 1);
    if (__sanitizer_print_stack_trace) {
        __sanitizer_print_stack_trace();
    }
    writeCrashInput();
    signal(SIGABRT, SIG_DFL);
    abort();
}

static void runOne(const std::vector<uint8_t> &input)
{
    current_data = input.data();
    current_size = input.size();
    alarm(timeout_seconds);
    LLVMFuzzerTestOneInput(input.data(), input.size());
    alarm(0);
}

static void mutate(std::vector<uint8_t> &data, std::mt19937_64 &rng)
{
    const int edits = 1 + rng() % 8;
    for (int i = 0; i < edits; ++i) {
        const size_t at = data.empty() ? 0 : rng() % data.size();
        switch (rng() % 5) {
            case 0:
                if (!data.empty()) {
                    data[at] ^= uint8_t(1u << (rng() % 8));
                }
                break;
            case 1:
                if (!data.empty()) {
                    data[at] = uint8_t(rng());
                }
                break;
            case 2:
                data.insert(data.begin() + at, uint8_t(rng()));
                break;
            case 3:
                if (!data.empty()) {
                    data.erase(data.begin() + at);
                }
                break;
            default:
                data.resize(at);
                break;
        }
    }
}

static int run(const std::filesystem::path &path, long mutations, std::mt19937_64 &rng)
{
    std::ifstream in(path, std::ios::binary);
    const std::vector<uint8_t> input((std::istreambuf_iterator<char>(in)),
                                     std::istreambuf_iterator<char>());
    runOne(input);
    for (long i = 0; i < mutations; ++i) {
        std::vector<uint8_t> mutated = input;
        mutate(mutated, rng);
        runOne(mutated);
    }
    return 1;
}

int main(int argc, char **argv)
{
    if (LLVMFuzzerInitialize) {
        LLVMFuzzerInitialize(&argc, &argv);
    }
    if (const char *timeout = getenv("FUZZ_TIMEOUT")) {
        timeout_seconds = (unsigned)atoi(timeout);
    }
    signal(SIGABRT, onCrash);
    signal(SIGSEGV, onCrash);
    signal(SIGALRM, onTimeout);
    if (__sanitizer_set_death_callback) {
        __sanitizer_set_death_callback(writeCrashInput);
    }
    const char *runs = getenv("FUZZ_MUTATE_RUNS");
    const char *seed = getenv("FUZZ_SEED");
    const long mutations = runs ? atol(runs) : 0;
    std::mt19937_64 rng(seed ? strtoull(seed, nullptr, 10) : 1);
    size_t count = 0;
    for (int i = 1; i < argc; ++i) {
        const std::filesystem::path path(argv[i]);
        if (std::filesystem::is_directory(path)) {
            for (const auto &entry : std::filesystem::recursive_directory_iterator(path)) {
                if (entry.is_regular_file()) {
                    count += run(entry.path(), mutations, rng);
                }
            }
        } else {
            count += run(path, mutations, rng);
        }
    }
    printf("%zu inputs, %ld mutations each\n", count, mutations);
    return 0;
}
