/* SPDX-License-Identifier: MIT */
#ifndef HONEYDEW_PLATFORM_H
#define HONEYDEW_PLATFORM_H

/*
 * Thin portability layer used by every translation unit.
 *
 * Linux, macOS, Termux and the BSDs use the POSIX implementation.
 * Windows uses Winsock 2 together with native critical sections,
 * condition variables and threads.  No external threading library is
 * required on Windows.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <process.h>
#include <io.h>
#include <direct.h>
#include <signal.h>

#if defined(_MSC_VER)
#define HD_THREAD_LOCAL __declspec(thread)
#else
#define HD_THREAD_LOCAL __thread
#endif

typedef SOCKET hd_socket_t;
typedef intptr_t hd_ssize_t;
typedef CRITICAL_SECTION hd_mutex_t;
typedef CONDITION_VARIABLE hd_cond_t;
typedef HANDLE hd_thread_t;

#define HD_INVALID_SOCKET INVALID_SOCKET
#define HD_SOCKET_ERROR SOCKET_ERROR
#define HD_PATH_SEPARATOR '\\'

#define hd_strcasecmp _stricmp
#define hd_strncasecmp _strnicmp
#define hd_getpid _getpid
#define hd_unlink _unlink
#define hd_mkdir_one(path) _mkdir(path)

#else /* POSIX */

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <strings.h>
#include <unistd.h>

typedef int hd_socket_t;
typedef ssize_t hd_ssize_t;
typedef pthread_mutex_t hd_mutex_t;
typedef pthread_cond_t hd_cond_t;
typedef pthread_t hd_thread_t;

#define HD_THREAD_LOCAL __thread

#define HD_INVALID_SOCKET (-1)
#define HD_SOCKET_ERROR (-1)
#define HD_PATH_SEPARATOR '/'

#define hd_strcasecmp strcasecmp
#define hd_strncasecmp strncasecmp
#define hd_getpid getpid
#define hd_unlink unlink
#define hd_mkdir_one(path) mkdir((path), 0700)

#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Sockets -------------------------------------------------------------- */

/* Must be called once before any socket is created. Returns 0 on success. */
int hd_socket_init(void);
void hd_socket_cleanup(void);

hd_socket_t hd_tcp_listen(const char *bind_address, int port, int backlog);
hd_socket_t hd_udp_bind(const char *bind_address, int port);
hd_socket_t hd_accept(hd_socket_t listener, struct sockaddr_storage *peer,
                      socklen_t *peer_len);
int hd_set_nonblocking(hd_socket_t sock, int enabled);
int hd_set_timeouts(hd_socket_t sock, int recv_ms, int send_ms);
int hd_set_nodelay(hd_socket_t sock);
int hd_socket_close(hd_socket_t sock);
int hd_socket_valid(hd_socket_t sock);
int hd_would_block(void);
const char *hd_socket_error(void);

hd_ssize_t hd_send(hd_socket_t sock, const void *data, size_t len);
hd_ssize_t hd_send_all(hd_socket_t sock, const void *data, size_t len);
hd_ssize_t hd_recv(hd_socket_t sock, void *buffer, size_t len);
/* Read one CRLF or LF terminated line. Returns length or -1. */
hd_ssize_t hd_recv_line(hd_socket_t sock, char *buffer, size_t capacity);
hd_ssize_t hd_sendto(hd_socket_t sock, const void *data, size_t len,
                     const struct sockaddr_storage *peer, socklen_t peer_len);

/* Format a peer address as text. Returns the destination buffer. */
const char *hd_peer_ip(const struct sockaddr_storage *peer, char *buffer,
                       size_t buffer_len);
int hd_peer_port(const struct sockaddr_storage *peer);

/* Local address of a connected socket, used by FTP passive mode. */
int hd_local_endpoint(hd_socket_t sock, char *buffer, size_t buffer_len,
                      int *port);

/* Threads and synchronisation ----------------------------------------- */

int hd_mutex_init(hd_mutex_t *mutex);
void hd_mutex_destroy(hd_mutex_t *mutex);
void hd_mutex_lock(hd_mutex_t *mutex);
void hd_mutex_unlock(hd_mutex_t *mutex);

int hd_cond_init(hd_cond_t *cond);
void hd_cond_destroy(hd_cond_t *cond);
/* timeout_ms < 0 waits indefinitely. Returns 0 when signalled, 1 on timeout. */
int hd_cond_wait(hd_cond_t *cond, hd_mutex_t *mutex, int timeout_ms);
void hd_cond_signal(hd_cond_t *cond);
void hd_cond_broadcast(hd_cond_t *cond);

int hd_thread_create(hd_thread_t *thread, void *(*entry)(void *), void *arg);
int hd_thread_join(hd_thread_t thread);
int hd_thread_detach(hd_thread_t thread);
unsigned long hd_thread_id(void);

/* Time ----------------------------------------------------------------- */

int64_t hd_now_ms(void);
int64_t hd_monotonic_ms(void);
void hd_sleep_ms(int64_t milliseconds);
void hd_format_iso8601(int64_t epoch_ms, char *buffer, size_t buffer_len);
struct tm *hd_localtime_r(const time_t *timep, struct tm *result);
struct tm *hd_gmtime_r(const time_t *timep, struct tm *result);

/* Process and filesystem ---------------------------------------------- */

int hd_daemonize(void);
int hd_write_pid_file(const char *path);
int hd_remove_pid_file(const char *path);
int hd_drop_privileges(const char *user, const char *group);
int hd_mkdir_p(const char *path);
int hd_path_exists(const char *path);
int hd_is_tty(FILE *stream);
void hd_enable_ansi_console(void);

typedef void (*hd_signal_cb_t)(int signal_number);
int hd_install_signal_handlers(hd_signal_cb_t callback);

int hd_random_bytes(void *buffer, size_t length);
void hd_hex_encode(const unsigned char *input, size_t input_len, char *output,
                   size_t output_len);

#ifdef __cplusplus
}
#endif

#endif
