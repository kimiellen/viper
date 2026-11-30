// spawn `viper-cli get <ref>` (fork + exec + pipe, no shell) and write the
// secret byte-exact to stdout.
// Usage: c++ -o viper-get get.cpp && ./viper-get <bookmark-id>/<record-name>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

static std::string get_secret(const char* ref) {
    int fds[2];
    if (pipe(fds) != 0) throw std::runtime_error("pipe");
    pid_t pid = fork();
    if (pid == 0) { // 子进程：stdout → pipe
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
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        throw std::runtime_error("viper-cli get failed");
    return secret; // 密钥原文逐字节（多行保真，无尾换行）
}

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: viper-get <bookmark-id>/<record-name>\n");
        return 2;
    }
    try {
        std::string secret = get_secret(argv[1]);
        std::fwrite(secret.data(), 1, secret.size(), stdout);
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }
}
