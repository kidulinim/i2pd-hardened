// i2pd-hardened: the I2CP server stops while its clients leave.
//  E1  16 clients with a session each close their sockets at the moment the server is stopped,
//      150 rounds: no session is terminated by two threads (its socket would be closed twice,
//      which throws and ends the router), and no destination is left
//  E2  the same with clients that connect and create their sessions just then
// The code before ends with "close: Bad file descriptor" in E1 within a few rounds.
#include <atomic>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>
#include <unistd.h>
#include "Identity.h"
#include "I2CP.h"
#include "test-sock.h"

#define CHECK(x) do { if (!(x)) { std::cerr << "failed: " #x " at line " << __LINE__ << std::endl; std::exit (1); } } while (0)

static std::vector<uint8_t> CreateSession (const i2p::data::PrivateKeys& keys)
{
	const std::string options = std::string ("\x18") + "i2cp.dontPublishLeaseSet" + "=" + "\x04" + "true" + ";";
	auto identity = keys.GetPublic ();
	std::vector<uint8_t> b (identity->GetFullLen ());
	identity->ToBuffer (b.data (), b.size ());
	b.push_back (options.size () >> 8); b.push_back (options.size ());
	b.insert (b.end (), options.begin (), options.end ());
	b.insert (b.end (), 8, 0); // date
	std::vector<uint8_t> sig (keys.GetSignatureLen ());
	keys.Sign (b.data (), b.size (), sig.data ());
	b.insert (b.end (), sig.begin (), sig.end ());
	uint32_t len = b.size ();
	std::vector<uint8_t> msg = { i2p::client::I2CP_PROTOCOL_BYTE, uint8_t (len >> 24), uint8_t (len >> 16),
		uint8_t (len >> 8), uint8_t (len), i2p::client::I2CP_CREATE_SESSION_MESSAGE };
	msg.insert (msg.end (), b.begin (), b.end ());
	return msg;
}

static bool IsCreated (int fd)
{
	uint8_t h[5];
	while (ReadAll (fd, h, 5, 5000) == 1)
	{
		uint32_t len = ((uint32_t)h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3];
		std::vector<uint8_t> p (len);
		if (len > 65535 || (len && ReadAll (fd, p.data (), len, 5000) != 1)) return false;
		if (h[4] == i2p::client::I2CP_SESSION_STATUS_MESSAGE)
			return len >= 3 && p[2] == i2p::client::eI2CPSessionStatusCreated;
	}
	return false;
}

int main ()
{
	signal (SIGPIPE, SIG_IGN); // a client of E2 can write to a server that is gone
	const int NUM_ROUNDS = 150, NUM_CLIENTS = 16;
	std::vector<i2p::data::PrivateKeys> keys;
	std::vector<std::vector<uint8_t> > requests;
	for (int i = 0; i < NUM_CLIENTS; i++)
	{
		keys.push_back (i2p::data::PrivateKeys::CreateRandomKeys (i2p::data::SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
			i2p::data::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD, true));
		requests.push_back (CreateSession (keys.back ()));
	}
	for (bool isSingleThread: { true, false })
		for (bool isLate: { false, true })
		{
			for (int round = 0; round < NUM_ROUNDS; round++)
			{
				auto port = FreePort ();
				auto srv = std::make_unique<i2p::client::I2CPServer> ("127.0.0.1", port, isSingleThread);
				srv->Start ();
				std::vector<int> fds;
				for (int i = 0; i < NUM_CLIENTS; i++)
				{
					fds.push_back (Connect (port));
					CHECK (fds.back () >= 0);
					if (!isLate) CHECK (WriteAll (fds.back (), requests[i].data (), requests[i].size ()));
				}
				std::vector<std::weak_ptr<const i2p::client::I2CPDestination> > destinations;
				if (!isLate)
					for (int i = 0; i < NUM_CLIENTS; i++)
					{
						CHECK (IsCreated (fds[i]));
						auto session = srv->FindSessionByIdentHash (keys[i].GetPublic ()->GetIdentHash ());
						CHECK (session);
						destinations.push_back (session->GetDestination ());
					}
				std::atomic<bool> isGo (false);
				std::thread clients ([&]()
					{
						while (!isGo);
						for (int i = 0; i < NUM_CLIENTS; i++)
						{
							if (isLate) (void)!write (fds[i], requests[i].data (), requests[i].size ());
							close (fds[i]);
						}
					});
				isGo = true;
				for (int i = 0; i < (round % 50) * 40; i++) (void)getppid (); // at one moment of it or another
				srv->Stop ();
				clients.join ();
				srv = nullptr;
				// one with a thread of its own is kept by the handlers its own service still has, as upstream
				if (isSingleThread) for (auto& it: destinations) CHECK (it.expired ());
			}
			std::cout << (isLate ? "E2 " : "E1 ") << NUM_ROUNDS << " times stopped while " << NUM_CLIENTS << " clients "
				<< (isLate ? "came" : "left") << ", destinations in " << (isSingleThread ? "one thread" : "threads of their own") << std::endl;
		}
	std::cout << "test-i2cp-stop: all checks passed" << std::endl;
	return 0;
}
