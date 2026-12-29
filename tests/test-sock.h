// i2pd-hardened: small blocking socket helpers for the tests of local servers (I2CP, SAM)
#ifndef TEST_SOCK_H__
#define TEST_SOCK_H__

#include <cstdint>
#include <cstring>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

inline sockaddr_in Loopback (uint16_t port)
{
	sockaddr_in addr;
	memset (&addr, 0, sizeof (addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl (INADDR_LOOPBACK);
	addr.sin_port = htons (port);
	return addr;
}

inline uint16_t FreePort () // of 127.0.0.1, for a server that starts right after this
{
	int fd = socket (AF_INET, SOCK_STREAM, 0);
	auto addr = Loopback (0);
	socklen_t len = sizeof (addr);
	uint16_t port = 0;
	if (!bind (fd, (sockaddr *)&addr, len) && !getsockname (fd, (sockaddr *)&addr, &len)) port = ntohs (addr.sin_port);
	close (fd);
	return port;
}

inline int Connect (uint16_t port) // -1 if nobody is there
{
	int fd = socket (AF_INET, SOCK_STREAM, 0);
	auto addr = Loopback (port);
	if (connect (fd, (sockaddr *)&addr, sizeof (addr))) { close (fd); return -1; }
	int one = 1; setsockopt (fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof (one));
	return fd;
}

inline bool WriteAll (int fd, const void * buf, size_t len)
{
	auto p = (const uint8_t *)buf;
	while (len)
	{
		ssize_t n = send (fd, p, len, MSG_NOSIGNAL);
		if (n <= 0) return false;
		p += n; len -= n;
	}
	return true;
}

// 1: got len bytes; 0: EOF or error; -1: timeout
inline int ReadAll (int fd, uint8_t * buf, size_t len, int timeoutMs)
{
	while (len)
	{
		pollfd p = { fd, POLLIN, 0 };
		int r = poll (&p, 1, timeoutMs);
		if (r == 0) return -1;
		if (r < 0) return 0;
		ssize_t n = recv (fd, buf, len, 0);
		if (n <= 0) return 0;
		buf += n; len -= n;
	}
	return 1;
}

#endif
