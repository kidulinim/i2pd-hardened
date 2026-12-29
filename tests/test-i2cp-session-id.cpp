// i2pd-hardened: every I2CP session has an id of its own. The id was two random bytes, also when
// another session had them: the new one was refused, and its end removed the other one.
//  SI1  the generator gives the same id again and again: every session is created, all ids differ
//  SI2  0xFFFF, "no session", is never given
//  SI3  sessions that are refused, whatever for, have no id, and end without touching another one
//  SI4  a second CreateSession on a connection is refused; the session that is there keeps its id
//  SI5  a session that ends is gone, the others stay
//  SI6  300 sessions out of 512 ids
#include <cassert>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <iostream>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#include <sys/random.h>
#include <unistd.h>
#include "Identity.h"
#include "I2CP.h"
#include "test-sock.h"

// what the router asks for two bytes at a time are session ids: ours first
static std::mutex g_RandomMutex;
static std::deque<uint16_t> g_Ids;
static bool g_IsNarrow = false;

extern "C" int RAND_bytes (unsigned char * buf, int num)
{
	for (int n = 0; n < num;)
	{
		auto r = getrandom (buf + n, num - n, 0);
		if (r > 0) n += r;
	}
	if (num == 2)
	{
		std::lock_guard<std::mutex> l(g_RandomMutex);
		uint16_t id; memcpy (&id, buf, 2);
		if (g_IsNarrow) id &= 0x01FF;
		if (!g_Ids.empty ()) { id = g_Ids.front (); g_Ids.pop_front (); }
		memcpy (buf, &id, 2);
	}
	return 1;
}

static void Next (std::deque<uint16_t> ids)
{
	std::lock_guard<std::mutex> l(g_RandomMutex);
	g_Ids = ids;
}

static size_t NumLeft ()
{
	std::lock_guard<std::mutex> l(g_RandomMutex);
	return g_Ids.size ();
}

static int g_Checks = 0;
#define CHECK(x) do { g_Checks++; if (!(x)) { std::cerr << __LINE__ << ": " << #x << std::endl; _exit (1); } } while (0)

// CreateSession payload: identity, options mapping, date, signature over all three
static std::vector<uint8_t> CreateSession (const i2p::data::PrivateKeys& keys, const std::string& opts)
{
	auto identity = keys.GetPublic ();
	std::vector<uint8_t> b (identity->GetFullLen ());
	identity->ToBuffer (b.data (), b.size ());
	std::vector<uint8_t> m;
	std::stringstream ss (opts);
	std::string kv;
	while (std::getline (ss, kv, ';'))
	{
		auto eq = kv.find ('=');
		if (eq == std::string::npos) continue;
		std::string k = kv.substr (0, eq), v = kv.substr (eq + 1);
		m.push_back (k.size ()); m.insert (m.end (), k.begin (), k.end ()); m.push_back ('=');
		m.push_back (v.size ()); m.insert (m.end (), v.begin (), v.end ()); m.push_back (';');
	}
	b.push_back (m.size () >> 8); b.push_back (m.size ());
	b.insert (b.end (), m.begin (), m.end ());
	b.insert (b.end (), 8, 0); // date
	std::vector<uint8_t> sig (keys.GetSignatureLen ());
	keys.Sign (b.data (), b.size (), sig.data ());
	b.insert (b.end (), sig.begin (), sig.end ());
	return b;
}

static bool SendMessage (int fd, uint8_t type, const std::vector<uint8_t>& payload)
{
	std::vector<uint8_t> msg (5);
	uint32_t len = payload.size ();
	msg[0] = len >> 24; msg[1] = len >> 16; msg[2] = len >> 8; msg[3] = len; msg[4] = type;
	msg.insert (msg.end (), payload.begin (), payload.end ());
	return WriteAll (fd, msg.data (), msg.size ());
}

// next message of the given type within 5 s; its payload, or empty
static std::vector<uint8_t> ReadMessage (int fd, uint8_t type)
{
	for (int i = 0; i < 8; i++)
	{
		uint8_t h[5];
		if (ReadAll (fd, h, 5, 5000) != 1) return {};
		uint32_t plen = ((uint32_t)h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3];
		if (plen > 65535) return {};
		std::vector<uint8_t> p (plen);
		if (plen && ReadAll (fd, p.data (), plen, 5000) != 1) return {};
		if (h[4] == type) return p;
	}
	return {};
}

static i2p::data::PrivateKeys NewKeys ()
{
	return i2p::data::PrivateKeys::CreateRandomKeys (i2p::data::SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
		i2p::data::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD);
}

const char PRIVATE[] = "i2cp.dontPublishLeaseSet=true;inbound.quantity=1;outbound.quantity=1";

struct Client
{
	int fd;
	i2p::data::PrivateKeys keys;
	int status = -1, id = -1; // of the last answer

	explicit Client (uint16_t port): fd (Connect (port)), keys (NewKeys ())
	{
		uint8_t proto = i2p::client::I2CP_PROTOCOL_BYTE;
		CHECK (fd >= 0 && WriteAll (fd, &proto, 1));
	}
	Client (const Client&) = delete;
	~Client () { Close (); }
	void Close () { if (fd >= 0) close (fd); fd = -1; }
	void Ask (const std::vector<uint8_t>& payload, uint8_t type = i2p::client::I2CP_CREATE_SESSION_MESSAGE)
	{
		CHECK (SendMessage (fd, type, payload));
		auto p = ReadMessage (fd, i2p::client::I2CP_SESSION_STATUS_MESSAGE);
		CHECK (p.size () == 3);
		id = p[0] << 8 | p[1]; status = p[2];
	}
	bool Create (const std::string& opts = PRIVATE)
	{
		Ask (CreateSession (keys, opts));
		return status == i2p::client::eI2CPSessionStatusCreated;
	}
};

typedef std::vector<std::unique_ptr<Client> > Clients;

// every one of them is found, by its Destination and by its id
static bool AreThere (i2p::client::I2CPServer& srv, const Clients& clients)
{
	for (auto& it: clients)
	{
		auto s = srv.FindSessionByIdentHash (it->keys.GetPublic ()->GetIdentHash ());
		if (!s || s->GetSessionID () != it->id || srv.FindSessionByID (it->id) != s) return false;
	}
	return true;
}

static bool Becomes (i2p::client::I2CPServer& srv, size_t num)
{
	for (int i = 0; i < 500; i++)
	{
		if (srv.GetSessionsList ().size () == num) return true;
		usleep (10000);
	}
	return false;
}

int main ()
{
	auto port = FreePort ();
	i2p::client::I2CPServer srv ("127.0.0.1", port, true);
	srv.Start ();
	Clients clients;
	auto add = [&]() { clients.push_back (std::make_unique<Client> (port)); return clients.back ()->Create (); };

	// SI1
	Next ({ 7, 7, 7, 9, 9, 7, 11 });
	CHECK (add () && add () && add ());
	CHECK (clients[0]->id == 7 && clients[1]->id == 9 && clients[2]->id == 11 && !NumLeft ());
	CHECK (srv.GetSessionsList ().size () == 3 && AreThere (srv, clients));
	std::cout << "SI1) the same id three times: 7, 9, 11, all three there" << std::endl;

	// SI2
	Next ({ 0xFFFF, 0xFFFF, 0 });
	CHECK (add () && clients[3]->id == 0 && !NumLeft ());
	Next ({});
	std::cout << "SI2) 0xFFFF is not given" << std::endl;

	// SI3: the generator would give the ids of the others
	for (int i = 1; i < 4; i++)
	{
		Next ({ 7, 9, 11, 0 });
		Client c (port);
		switch (i)
		{
			case 1: c.Ask (std::vector<uint8_t> (20, 0xFF)); break; // no identity
			case 2: // another one's Destination
				c.keys = clients[1]->keys;
				CHECK (!c.Create ());
			break;
			case 3: // signature
			{
				auto m = CreateSession (c.keys, PRIVATE);
				m.back () ^= 1;
				c.Ask (m);
			}
		}
		CHECK (c.status == i2p::client::eI2CPSessionStatusInvalid);
		CHECK (c.id == 0xFFFF);
		c.Close ();
		usleep (50000);
		CHECK (srv.GetSessionsList ().size () == 4 && AreThere (srv, clients));
	}
	std::cout << "SI3) three that are refused: no id, the others are there" << std::endl;

	// SI4
	Next ({ 9, 500 });
	{
		auto& c = *clients[0];
		c.Ask (CreateSession (NewKeys (), PRIVATE));
		CHECK (c.status == i2p::client::eI2CPSessionStatusRefused && c.id == 0xFFFF);
		c.id = 7;
		CHECK (srv.GetSessionsList ().size () == 4 && AreThere (srv, clients));
	}
	std::cout << "SI4) a second session on a connection is refused, the first keeps its id" << std::endl;

	// SI5
	clients[0]->Ask ({}, i2p::client::I2CP_DESTROY_SESSION_MESSAGE);
	CHECK (clients[0]->status == i2p::client::eI2CPSessionStatusDestroyed && clients[0]->id == 7);
	CHECK (Becomes (srv, 3));
	clients[1]->Close ();
	CHECK (Becomes (srv, 2));
	clients.erase (clients.begin (), clients.begin () + 2);
	CHECK (AreThere (srv, clients));
	Next ({ 11, 7 });
	CHECK (add () && clients.back ()->id == 7);
	std::cout << "SI5) whoever ends is gone, his id is free again" << std::endl;

	// SI6
	Next ({});
	g_IsNarrow = true;
	while (clients.size () < 300) CHECK (add ());
	std::set<int> ids;
	for (auto& it: clients) ids.insert (it->id);
	CHECK (ids.size () == 300 && srv.GetSessionsList ().size () == 300 && AreThere (srv, clients));
	std::cout << "SI6) 300 sessions, 300 ids out of 512" << std::endl;

	clients.clear ();
	CHECK (Becomes (srv, 0));
	srv.Stop ();
	std::cout << "test-i2cp-session-id: all checks passed (" << g_Checks << ")" << std::endl;
	return 0;
}
