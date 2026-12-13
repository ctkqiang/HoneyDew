/* SPDX-License-Identifier: MIT */
#include "../include/platform.h"

#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <bcrypt.h>
#include <sys/stat.h>
#else
#include <fcntl.h>
#include <netinet/tcp.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <sys/time.h>
#if defined(__linux__) || defined(__ANDROID__)
#include <sys/random.h>
#endif
#endif

/* ---------------------------------------------------------------------- */
/* Sockets                                                                */
/* ---------------------------------------------------------------------- */

int hd_socket_init(void) {
#if defined(_WIN32)
  WSADATA data;
  return WSAStartup(MAKEWORD(2, 2), &data) == 0 ? 0 : -1;
#else
  return 0;
#endif
}

void hd_socket_cleanup(void) {
#if defined(_WIN32)
  WSACleanup();
#endif
}

static hd_socket_t hd_bind_socket(const char *bind_address, int port, int sock_type,
                          int backlog) {
  char port_text[16];
  struct addrinfo hints;
  struct addrinfo *result = NULL;
  struct addrinfo *candidate;
  hd_socket_t listener = HD_INVALID_SOCKET;
  int rc;

  snprintf(port_text, sizeof(port_text), "%d", port);
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = sock_type;
  hints.ai_flags = AI_PASSIVE;

  const char *node = NULL;
  if (bind_address && bind_address[0] != '\0' && strcmp(bind_address, "*") != 0 &&
      strcmp(bind_address, "0.0.0.0") != 0 &&
      strcmp(bind_address, "::") != 0) {
    node = bind_address;
  }

  rc = getaddrinfo(node, port_text, &hints, &result);
  if (rc != 0) {
    return HD_INVALID_SOCKET;
  }

  for (candidate = result; candidate != NULL; candidate = candidate->ai_next) {
    int one = 1;
    listener = (hd_socket_t)socket(candidate->ai_family, candidate->ai_socktype,
                                   candidate->ai_protocol);
    if (!hd_socket_valid(listener)) {
      continue;
    }

    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, (const char *)&one,
               sizeof(one));

    if (candidate->ai_family == AF_INET6) {
      int v6_only = 0;
      setsockopt(listener, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&v6_only,
                 sizeof(v6_only));
    }

    if (bind(listener, candidate->ai_addr, (socklen_t)candidate->ai_addrlen) ==
        0) {
      if (sock_type == SOCK_STREAM) {
        if (listen(listener, backlog) != 0) {
          hd_socket_close(listener);
          listener = HD_INVALID_SOCKET;
          continue;
        }
      }
      break;
    }

    hd_socket_close(listener);
    listener = HD_INVALID_SOCKET;
  }

  freeaddrinfo(result);
  return listener;
}

hd_socket_t hd_tcp_listen(const char *bind_address, int port, int backlog) {
  return hd_bind_socket(bind_address, port, SOCK_STREAM, backlog);
}

hd_socket_t hd_udp_bind(const char *bind_address, int port) {
  return hd_bind_socket(bind_address, port, SOCK_DGRAM, 0);
}

hd_socket_t hd_accept(hd_socket_t listener, struct sockaddr_storage *peer,
                      socklen_t *peer_len) {
  return accept(listener, (struct sockaddr *)peer, peer_len);
}

int hd_socket_valid(hd_socket_t sock) { return sock != HD_INVALID_SOCKET; }

int hd_set_nonblocking(hd_socket_t sock, int enabled) {
#if defined(_WIN32)
  u_long mode = enabled ? 1UL : 0UL;
  return ioctlsocket(sock, FIONBIO, &mode) == 0 ? 0 : -1;
#else
  int flags = fcntl(sock, F_GETFL, 0);
  if (flags < 0) {
    return -1;
  }
  flags = enabled ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
  return fcntl(sock, F_SETFL, flags) == 0 ? 0 : -1;
#endif
}

int hd_set_timeouts(hd_socket_t sock, int recv_ms, int send_ms) {
#if defined(_WIN32)
  DWORD value;
  if (recv_ms > 0) {
    value = (DWORD)recv_ms;
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&value,
                   sizeof(value)) != 0) {
      return -1;
    }
  }
  if (send_ms > 0) {
    value = (DWORD)send_ms;
    if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&value,
                   sizeof(value)) != 0) {
      return -1;
    }
  }
#else
  struct timeval tv;
  if (recv_ms > 0) {
    tv.tv_sec = recv_ms / 1000;
    tv.tv_usec = (recv_ms % 1000) * 1000;
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) {
      return -1;
    }
  }
  if (send_ms > 0) {
    tv.tv_sec = send_ms / 1000;
    tv.tv_usec = (send_ms % 1000) * 1000;
    if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) {
      return -1;
    }
  }
#endif
  return 0;
}

int hd_set_nodelay(hd_socket_t sock) {
  int one = 1;
  return setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&one,
                    sizeof(one));
}

int hd_socket_close(hd_socket_t sock) {
  if (!hd_socket_valid(sock)) {
    return 0;
  }
#if defined(_WIN32)
  return closesocket(sock);
#else
  return close(sock);
#endif
}

int hd_would_block(void) {
#if defined(_WIN32)
  int error = WSAGetLastError();
  return error == WSAEWOULDBLOCK || error == WSAEINPROGRESS;
#else
  return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINPROGRESS;
#endif
}

const char *hd_socket_error(void) {
  static HD_THREAD_LOCAL char buffer[256];
#if defined(_WIN32)
  int error = WSAGetLastError();
  snprintf(buffer, sizeof(buffer), "WSA error %d", error);
#else
  snprintf(buffer, sizeof(buffer), "%s", strerror(errno));
#endif
  return buffer;
}

hd_ssize_t hd_send(hd_socket_t sock, const void *data, size_t len) {
#if defined(_WIN32)
  int chunk = len > (size_t)INT32_MAX ? INT32_MAX : (int)len;
  return (hd_ssize_t)send(sock, (const char *)data, chunk, 0);
#else
  for (;;) {
    ssize_t sent;
#ifdef MSG_NOSIGNAL
    sent = send(sock, data, len, MSG_NOSIGNAL);
#else
    sent = send(sock, data, len, 0);
#endif
    if (sent < 0 && errno == EINTR) {
      continue;
    }
    return sent;
  }
#endif
}

hd_ssize_t hd_send_all(hd_socket_t sock, const void *data, size_t len) {
  size_t offset = 0;
  while (offset < len) {
    hd_ssize_t sent = hd_send(sock, (const unsigned char *)data + offset,
                              len - offset);
    if (sent < 0) {
      return -1;
    }
    if (sent == 0) {
      break;
    }
    offset += (size_t)sent;
  }
  return (hd_ssize_t)offset;
}

hd_ssize_t hd_recv(hd_socket_t sock, void *buffer, size_t len) {
#if defined(_WIN32)
  int chunk = len > (size_t)INT32_MAX ? INT32_MAX : (int)len;
  return (hd_ssize_t)recv(sock, (char *)buffer, chunk, 0);
#else
  for (;;) {
    ssize_t received = recv(sock, buffer, len, 0);
    if (received < 0 && errno == EINTR) {
      continue;
    }
    return received;
  }
#endif
}

hd_ssize_t hd_recv_line(hd_socket_t sock, char *buffer, size_t capacity) {
  size_t used = 0;
  while (used + 1 < capacity) {
    char c;
    hd_ssize_t received = hd_recv(sock, &c, 1);
    if (received <= 0) {
      return -1;
    }
    if (c == '\n') {
      if (used > 0 && buffer[used - 1] == '\r') {
        used--;
      }
      buffer[used] = '\0';
      return (hd_ssize_t)used;
    }
    buffer[used++] = c;
  }
  buffer[used] = '\0';
  return (hd_ssize_t)used;
}

hd_ssize_t hd_sendto(hd_socket_t sock, const void *data, size_t len,
                     const struct sockaddr_storage *peer, socklen_t peer_len) {
  return (hd_ssize_t)sendto(sock, (const char *)data,
#if defined(_WIN32)
                            (int)len,
#else
                            len,
#endif
                            0, (const struct sockaddr *)peer, peer_len);
}

const char *hd_peer_ip(const struct sockaddr_storage *peer, char *buffer,
                       size_t buffer_len) {
  if (!peer || !buffer || buffer_len == 0) {
    return "";
  }
  if (peer->ss_family == AF_INET) {
    const struct sockaddr_in *addr = (const struct sockaddr_in *)peer;
    return inet_ntop(AF_INET, &addr->sin_addr, buffer, (socklen_t)buffer_len);
  }
  if (peer->ss_family == AF_INET6) {
    const struct sockaddr_in6 *addr = (const struct sockaddr_in6 *)peer;
    const unsigned char *bytes = (const unsigned char *)&addr->sin6_addr;
    static const unsigned char mapped_prefix[12] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
    if (memcmp(bytes, mapped_prefix, sizeof(mapped_prefix)) == 0) {
      return inet_ntop(AF_INET, bytes + 12, buffer, (socklen_t)buffer_len);
    }
    return inet_ntop(AF_INET6, &addr->sin6_addr, buffer, (socklen_t)buffer_len);
  }
  buffer[0] = '\0';
  return buffer;
}

int hd_local_endpoint(hd_socket_t sock, char *buffer, size_t buffer_len,
                      int *port) {
  struct sockaddr_storage address;
  socklen_t length = sizeof(address);
  if (getsockname(sock, (struct sockaddr *)&address, &length) != 0) {
    return -1;
  }
  if (buffer && buffer_len) {
    hd_peer_ip(&address, buffer, buffer_len);
  }
  if (port) {
    *port = hd_peer_port(&address);
  }
  return 0;
}

int hd_peer_port(const struct sockaddr_storage *peer) {
  if (!peer) {
    return 0;
  }
  if (peer->ss_family == AF_INET) {
    return ntohs(((const struct sockaddr_in *)peer)->sin_port);
  }
  if (peer->ss_family == AF_INET6) {
    return ntohs(((const struct sockaddr_in6 *)peer)->sin6_port);
  }
  return 0;
}

/* ---------------------------------------------------------------------- */
/* Threads                                                                */
/* ---------------------------------------------------------------------- */

#if !defined(_WIN32)
int hd_mutex_init(hd_mutex_t *mutex) { return pthread_mutex_init(mutex, NULL); }
void hd_mutex_destroy(hd_mutex_t *mutex) { pthread_mutex_destroy(mutex); }
void hd_mutex_lock(hd_mutex_t *mutex) { pthread_mutex_lock(mutex); }
void hd_mutex_unlock(hd_mutex_t *mutex) { pthread_mutex_unlock(mutex); }

int hd_cond_init(hd_cond_t *cond) { return pthread_cond_init(cond, NULL); }
void hd_cond_destroy(hd_cond_t *cond) { pthread_cond_destroy(cond); }

int hd_cond_wait(hd_cond_t *cond, hd_mutex_t *mutex, int timeout_ms) {
  if (timeout_ms < 0) {
    return pthread_cond_wait(cond, mutex) == 0 ? 0 : 1;
  }
  struct timeval now;
  struct timespec deadline;
  gettimeofday(&now, NULL);
  deadline.tv_sec = now.tv_sec + timeout_ms / 1000;
  deadline.tv_nsec = now.tv_usec * 1000L + (timeout_ms % 1000) * 1000000L;
  if (deadline.tv_nsec >= 1000000000L) {
    deadline.tv_sec += 1;
    deadline.tv_nsec -= 1000000000L;
  }
  return pthread_cond_timedwait(cond, mutex, &deadline) == 0 ? 0 : 1;
}

void hd_cond_signal(hd_cond_t *cond) { pthread_cond_signal(cond); }
void hd_cond_broadcast(hd_cond_t *cond) { pthread_cond_broadcast(cond); }

int hd_thread_create(hd_thread_t *thread, void *(*entry)(void *), void *arg) {
  return pthread_create(thread, NULL, entry, arg);
}
int hd_thread_join(hd_thread_t thread) {
  return pthread_join(thread, NULL);
}
int hd_thread_detach(hd_thread_t thread) { return pthread_detach(thread); }
unsigned long hd_thread_id(void) {
  return (unsigned long)pthread_self();
}

#else /* Windows */

int hd_mutex_init(hd_mutex_t *mutex) {
  InitializeCriticalSection(mutex);
  return 0;
}
void hd_mutex_destroy(hd_mutex_t *mutex) { DeleteCriticalSection(mutex); }
void hd_mutex_lock(hd_mutex_t *mutex) { EnterCriticalSection(mutex); }
void hd_mutex_unlock(hd_mutex_t *mutex) { LeaveCriticalSection(mutex); }

int hd_cond_init(hd_cond_t *cond) {
  InitializeConditionVariable(cond);
  return 0;
}
void hd_cond_destroy(hd_cond_t *cond) { (void)cond; }

int hd_cond_wait(hd_cond_t *cond, hd_mutex_t *mutex, int timeout_ms) {
  DWORD wait = timeout_ms < 0 ? INFINITE : (DWORD)timeout_ms;
  if (SleepConditionVariableCS(cond, mutex, wait)) {
    return 0;
  }
  return GetLastError() == ERROR_TIMEOUT ? 1 : 1;
}

void hd_cond_signal(hd_cond_t *cond) { WakeConditionVariable(cond); }
void hd_cond_broadcast(hd_cond_t *cond) { WakeAllConditionVariable(cond); }

typedef struct {
  void *(*entry)(void *);
  void *arg;
} hd_thread_start_t;

static unsigned __stdcall hd_thread_trampoline(void *param) {
  hd_thread_start_t *start = (hd_thread_start_t *)param;
  void *(*entry)(void *) = start->entry;
  void *arg = start->arg;
  free(start);
  entry(arg);
  return 0;
}

int hd_thread_create(hd_thread_t *thread, void *(*entry)(void *), void *arg) {
  hd_thread_start_t *start = malloc(sizeof(*start));
  if (!start) {
    return -1;
  }
  start->entry = entry;
  start->arg = arg;
  *thread = (HANDLE)_beginthreadex(NULL, 0, hd_thread_trampoline, start, 0, NULL);
  if (*thread == 0) {
    free(start);
    return -1;
  }
  return 0;
}

int hd_thread_join(hd_thread_t thread) {
  DWORD result = WaitForSingleObject(thread, INFINITE);
  CloseHandle(thread);
  return result == WAIT_OBJECT_0 ? 0 : -1;
}

int hd_thread_detach(hd_thread_t thread) {
  CloseHandle(thread);
  return 0;
}

unsigned long hd_thread_id(void) { return (unsigned long)GetCurrentThreadId(); }

#endif

/* ---------------------------------------------------------------------- */
/* Time                                                                   */
/* ---------------------------------------------------------------------- */

int64_t hd_now_ms(void) {
#if defined(_WIN32)
  FILETIME file_time;
  ULARGE_INTEGER value;
  GetSystemTimeAsFileTime(&file_time);
  value.LowPart = file_time.dwLowDateTime;
  value.HighPart = file_time.dwHighDateTime;
  /* 100-ns intervals since 1601-01-01; convert to Unix epoch. */
  return (int64_t)((value.QuadPart - 116444736000000000ULL) / 10000ULL);
#else
  struct timeval tv;
  gettimeofday(&tv, NULL);
  return (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
#endif
}

int64_t hd_monotonic_ms(void) {
#if defined(_WIN32)
  return (int64_t)GetTickCount64();
#else
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000L;
#endif
}

void hd_sleep_ms(int64_t milliseconds) {
  if (milliseconds <= 0) {
    return;
  }
#if defined(_WIN32)
  Sleep((DWORD)milliseconds);
#else
  struct timespec ts;
  ts.tv_sec = (time_t)(milliseconds / 1000);
  ts.tv_nsec = (long)((milliseconds % 1000) * 1000000L);
  while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
  }
#endif
}

struct tm *hd_localtime_r(const time_t *timep, struct tm *result) {
#if defined(_WIN32)
  return localtime_s(result, timep) == 0 ? result : NULL;
#else
  return localtime_r(timep, result);
#endif
}

struct tm *hd_gmtime_r(const time_t *timep, struct tm *result) {
#if defined(_WIN32)
  return gmtime_s(result, timep) == 0 ? result : NULL;
#else
  return gmtime_r(timep, result);
#endif
}

void hd_format_iso8601(int64_t epoch_ms, char *buffer, size_t buffer_len) {
  time_t seconds = (time_t)(epoch_ms / 1000);
  int millis = (int)(epoch_ms % 1000);
  struct tm tm_value;
  if (!buffer || buffer_len == 0) {
    return;
  }
  if (!hd_gmtime_r(&seconds, &tm_value)) {
    buffer[0] = '\0';
    return;
  }
  size_t used = strftime(buffer, buffer_len, "%Y-%m-%dT%H:%M:%S", &tm_value);
  if (used > 0 && used < buffer_len) {
    snprintf(buffer + used, buffer_len - used, ".%03dZ", millis);
  }
}

/* ---------------------------------------------------------------------- */
/* Process, filesystem, signals                                           */
/* ---------------------------------------------------------------------- */

int hd_mkdir_p(const char *path) {
  char buffer[1024];
  size_t length;
  if (!path || path[0] == '\0') {
    return -1;
  }
  length = strlen(path);
  if (length >= sizeof(buffer)) {
    return -1;
  }
  memcpy(buffer, path, length + 1);

  for (size_t i = 1; i < length; i++) {
    if (buffer[i] == '/' || buffer[i] == '\\') {
      char saved = buffer[i];
      buffer[i] = '\0';
      hd_mkdir_one(buffer);
      buffer[i] = saved;
    }
  }
  if (hd_mkdir_one(buffer) != 0) {
#if defined(_WIN32)
    return _access(buffer, 0) == 0 ? 0 : -1;
#else
    return access(buffer, F_OK) == 0 ? 0 : -1;
#endif
  }
  return 0;
}

int hd_path_exists(const char *path) {
#if defined(_WIN32)
  return _access(path, 0) == 0;
#else
  return access(path, F_OK) == 0;
#endif
}

int hd_is_tty(FILE *stream) {
#if defined(_WIN32)
  return _isatty(_fileno(stream));
#else
  return isatty(fileno(stream));
#endif
}

void hd_enable_ansi_console(void) {
#if defined(_WIN32)
  HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
  DWORD mode = 0;
  if (output != INVALID_HANDLE_VALUE && GetConsoleMode(output, &mode)) {
    SetConsoleMode(output, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
  }
  output = GetStdHandle(STD_ERROR_HANDLE);
  if (output != INVALID_HANDLE_VALUE && GetConsoleMode(output, &mode)) {
    SetConsoleMode(output, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
  }
#endif
}

int hd_write_pid_file(const char *path) {
  FILE *file;
  if (!path || path[0] == '\0') {
    return 0;
  }
  file = fopen(path, "w");
  if (!file) {
    return -1;
  }
  fprintf(file, "%ld\n", (long)hd_getpid());
  fclose(file);
#if !defined(_WIN32)
  chmod(path, 0644);
#endif
  return 0;
}

int hd_remove_pid_file(const char *path) {
  if (!path || path[0] == '\0') {
    return 0;
  }
  return remove(path);
}

int hd_daemonize(void) {
#if defined(_WIN32)
  return 0;
#else
  pid_t pid = fork();
  if (pid < 0) {
    return -1;
  }
  if (pid > 0) {
    _exit(0);
  }
  if (setsid() < 0) {
    return -1;
  }
  pid = fork();
  if (pid < 0) {
    return -1;
  }
  if (pid > 0) {
    _exit(0);
  }
  int null_fd = open("/dev/null", O_RDWR);
  if (null_fd >= 0) {
    dup2(null_fd, STDIN_FILENO);
    dup2(null_fd, STDOUT_FILENO);
    dup2(null_fd, STDERR_FILENO);
    if (null_fd > STDERR_FILENO) {
      close(null_fd);
    }
  }
  return 0;
#endif
}

int hd_drop_privileges(const char *user, const char *group) {
#if defined(_WIN32)
  (void)user;
  (void)group;
  return user && user[0] ? -1 : 0;
#else
  if ((!user || user[0] == '\0') && (!group || group[0] == '\0')) {
    return 0;
  }

  gid_t target_gid = getgid();
  uid_t target_uid = getuid();

  if (group && group[0] != '\0') {
    struct group *gr = getgrnam(group);
    if (!gr) {
      fprintf(stderr, "unknown group: %s\n", group);
      return -1;
    }
    target_gid = gr->gr_gid;
  }

  if (user && user[0] != '\0') {
    struct passwd *pw = getpwnam(user);
    if (!pw) {
      fprintf(stderr, "unknown user: %s\n", user);
      return -1;
    }
    target_uid = pw->pw_uid;
    if ((!group || group[0] == '\0') && pw->pw_gid != 0) {
      target_gid = pw->pw_gid;
    }
    if (initgroups(user, target_gid) != 0) {
      fprintf(stderr, "initgroups failed: %s\n", strerror(errno));
      return -1;
    }
  }

  if (setgid(target_gid) != 0) {
    fprintf(stderr, "setgid failed: %s\n", strerror(errno));
    return -1;
  }
  if (user && user[0] != '\0' && setuid(target_uid) != 0) {
    fprintf(stderr, "setuid failed: %s\n", strerror(errno));
    return -1;
  }
  return 0;
#endif
}

static hd_signal_cb_t g_signal_callback = NULL;

#if defined(_WIN32)
static BOOL WINAPI hd_console_handler(DWORD control_type) {
  if (!g_signal_callback) {
    return FALSE;
  }
  switch (control_type) {
  case CTRL_C_EVENT:
  case CTRL_BREAK_EVENT:
    g_signal_callback(SIGINT);
    return TRUE;
  case CTRL_CLOSE_EVENT:
  case CTRL_LOGOFF_EVENT:
  case CTRL_SHUTDOWN_EVENT:
    g_signal_callback(SIGTERM);
    return TRUE;
  default:
    return FALSE;
  }
}
#else
static void hd_posix_signal_handler(int signal_number) {
  if (g_signal_callback) {
    g_signal_callback(signal_number);
  }
}
#endif

int hd_install_signal_handlers(hd_signal_cb_t callback) {
  g_signal_callback = callback;
#if defined(_WIN32)
  SetConsoleCtrlHandler(hd_console_handler, TRUE);
  return 0;
#else
  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_handler = hd_posix_signal_handler;
  sigemptyset(&action.sa_mask);
  action.sa_flags = 0;
  sigaction(SIGINT, &action, NULL);
  sigaction(SIGTERM, &action, NULL);
  signal(SIGPIPE, SIG_IGN);
  return 0;
#endif
}

int hd_random_bytes(void *buffer, size_t length) {
#if defined(_WIN32)
  if (BCryptGenRandom(NULL, (PUCHAR)buffer, (ULONG)length,
                      BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0) {
    return 0;
  }
  return -1;
#else
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
  arc4random_buf(buffer, length);
  return 0;
#elif defined(__linux__) && !defined(__ANDROID__)
  size_t offset = 0;
  while (offset < length) {
    ssize_t received = getrandom((unsigned char *)buffer + offset,
                                 length - offset, 0);
    if (received < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    offset += (size_t)received;
  }
  if (offset == length) {
    return 0;
  }
#endif
  /* Portable fallback: Android bionic older than API 28 has no getrandom(),
     and some sandboxes deny the syscall. */
  {
    int descriptor = open("/dev/urandom", O_RDONLY);
    if (descriptor < 0) {
      return -1;
    }
    size_t offset = 0;
    while (offset < length) {
      ssize_t received = read(descriptor, (unsigned char *)buffer + offset,
                              length - offset);
      if (received <= 0) {
        if (received < 0 && errno == EINTR) {
          continue;
        }
        close(descriptor);
        return -1;
      }
      offset += (size_t)received;
    }
    close(descriptor);
    return 0;
  }
#endif
}

void hd_hex_encode(const unsigned char *input, size_t input_len, char *output,
                   size_t output_len) {
  static const char hex[] = "0123456789abcdef";
  size_t position = 0;
  if (!output || output_len == 0) {
    return;
  }
  for (size_t i = 0; i < input_len && position + 2 < output_len; i++) {
    output[position++] = hex[(input[i] >> 4) & 0x0F];
    output[position++] = hex[input[i] & 0x0F];
  }
  output[position] = '\0';
}
