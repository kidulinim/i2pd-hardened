// i2pd-hardened: the BOB command channel stops while its clients clear their tunnels.
//  B1  8 clients with a running tunnel each send "clear" at the moment the channel is stopped,
//      60 rounds: no destination is stopped and deleted by two threads
// The code before ends with a crash in B1 within a few rounds.
#include <atomic>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>
#include <vector>
#include <unistd.h>
#include "BOB.h"
#include "test-sock.h"

#define CHECK(x) do { if (!(x)) { std::cerr << "failed: " #x " at line " << __LINE__ << std::endl; std::exit (1); } } while (0)

static const int NUM_ROUNDS = 60, NUM_CLIENTS = 8;

static std::string ReadLine (int fd)
{
	std::string s;
	for (uint8_t c; ReadAll (fd, &c, 1, 5000) == 1 && c != '\n';) s.push_back (c);
	return s;
}

static void Say (int fd, const std::string& s) { (void)!send (fd, s.data (), s.size (), MSG_NOSIGNAL); }

int main ()
{
	signal (SIGPIPE, SIG_IGN);
	for (int round = 0; round < NUM_ROUNDS; round++)
	{
		auto port = FreePort ();
		i2p::client::BOBCommandChannel srv ("127.0.0.1", port);
		srv.Start ();
		std::vector<int> fds;
		for (int i = 0; i < NUM_CLIENTS; i++)
		{
			auto fd = Connect (port);
			CHECK (fd >= 0);
			fds.push_back (fd);
			ReadLine (fd); // version
			CHECK (ReadLine (fd) == "OK");
			for (auto& it: { "setnick b" + std::to_string (i), std::string ("newkeys"), "inport " + std::to_string (FreePort ()), std::string ("start") })
			{
				Say (fd, it + "\n");
				CHECK (ReadLine (fd).substr (0, 2) == "OK");
			}
		}
		std::atomic<bool> isGo (false);
		std::thread clients ([&]()
			{
				while (!isGo);
				for (auto fd: fds) { Say (fd, "stop\nclear\n"); close (fd); }
			});
		isGo = true;
		for (int i = 0; i < (round % 20) * 100; i++) (void)getppid (); // at one moment of it or another
		srv.Stop ();
		clients.join ();
	}
	std::cout << "B1 " << NUM_ROUNDS << " times stopped while " << NUM_CLIENTS << " clients cleared their tunnels" << std::endl;
	std::cout << "test-bob-stop: all checks passed" << std::endl;
	return 0;
}
