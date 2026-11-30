// spawn `viper-cli get <ref>` (fork + exec + pipe, no shell) and write the
// secret byte-exact to stdout. The child's exit code is passed through.
// Usage: c++ -o viper-get get.cpp && ./viper-get <bookmark-id>/<record-name>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

struct Fetch {
    int code;      // child exit code: 0 ok, 1 fetch failed, 2 usage, 127 exec failed
    std::string out; // secret verbatim, byte-exact (ADR-0004: no cli-added newline)
};

static Fetch get_secret(const char* ref) {
    int fds[2];
    if (pipe(fds) != 0) throw std::runtime_error("pipe");
    pid_t pid = fork();
    if (pid == 0) { // child: stdout -> pipe (stderr stays inherited)
        dup2(fds[1], STDOUT_FILENO);
        close(fds[0]);
        close(fds[1]);
        setenv("VIPER_CLIENT_NAME", "example-cpp", 1);
        execlp("viper-cli", "viper-cli", "get", ref, (char*)nullptr);
        _exit(127);
    }
    close(fds[1]);
    std::string secret;
    char buf[4096];
    ssize_t n;
    while ((n = read(fds[0], buf, sizeof buf)) > 0) secret.append(buf, n);
    close(fds[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
    return {code, secret};
}

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: viper-get <bookmark-id>/<record-name>\n");
        return 2;
    }
    try {
        Fetch r = get_secret(argv[1]);
        if (r.code != 0) return r.code; // exit-code passthrough (2 = caller bug)
        std::fwrite(r.out.data(), 1, r.out.size(), stdout);
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }
}
