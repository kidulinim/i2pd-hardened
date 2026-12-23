// i2pd-hardened (from INIM patch 0023): an ECIES-X25519 New Session is taken once, and
// only if its time is about ours (ECIES spec, "Replay prevention"). In-process, no
// network; the wall clock is moved.
//  RP1) the same New Session again, at once and when the session it opened may be
//       replaced (after 120 s): nothing is delivered, the session stays, counted;
//  RP2) 20 minutes of talk with an old New Session replayed every 15 s: nothing lost;
//  RP3) the sender's clock: up to 5 minutes behind and 2 minutes ahead of ours;
//  RP4) no DateTime block at the start of the payload: refused;
//  RP5) other New Sessions of the same peer are not replays, and a replay dropped just
//       before one does not hold it back (new sessions are taken at most every 200 ms);
//  RP6) keys are forgotten once the time alone refuses their New Session;
//  RP7) a New Session altered on its way leaves no key: the genuine one is still taken.
#include <iostream>
#include <memory>
#include <thread>
#include <vector>
#include <sys/syscall.h>
#include <time.h>
#include "Crypto.h"
#include "Destination.h"
#include "ECIESX25519AEADRatchetSession.h"
#include "I2NPProtocol.h"
#include "Identity.h"

using i2p::garlic::GarlicDestination;
using i2p::garlic::ECIESX25519AEADRatchetSession;

static int64_t g_shift = 0; // seconds the wall clock is ahead
extern "C" int clock_gettime (clockid_t c, struct timespec * ts) noexcept
{
	int r = syscall (SYS_clock_gettime, c, ts);
	if (!r && c == CLOCK_REALTIME) ts->tv_sec += g_shift;
	return r;
}

static i2p::data::CryptoKeyType g_type = i2p::data::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD; // of the sessions
static i2p::data::PrivateKeys NewKeys ()
{
	return i2p::data::PrivateKeys::CreateRandomKeys (i2p::data::SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
		i2p::data::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD);
}

// Destination that counts the cloves handed to it (= payload delivered).
class TestDest: public i2p::client::ClientDestination
{
		static const i2p::util::Mapping * Params ()
		{
			static i2p::util::Mapping x25519, both; // both types, as i2pd's own tunnels
			x25519.Insert (i2p::client::I2CP_PARAM_LEASESET_ENCRYPTION_TYPE, "4");
			both.Insert (i2p::client::I2CP_PARAM_LEASESET_ENCRYPTION_TYPE, "6,4");
			return g_type == i2p::data::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD ? &x25519 : &both;
		}
	public:
		TestDest (boost::asio::io_context& service): ClientDestination (service, NewKeys (), false, Params ()) {}
		using GarlicDestination::HandleGarlicMessage;
		using GarlicDestination::GetECIESx25519SessionsListSync;
		int cloves = 0;
	protected:
		bool HandleCloveI2NPMessage (i2p::I2NPMessageType typeID, const uint8_t * payload, size_t len,
			uint32_t msgID, i2p::garlic::ECIESX25519AEADRatchetSession * from) override
		{
			cloves++;
			return true;
		}
};

static const uint8_t * StaticKey (const i2p::client::ClientDestination& d)
{
	return d.GetEncryptionPublicKey (g_type);
}

static std::shared_ptr<i2p::I2NPMessage> Msg () { return i2p::CreateDeliveryStatusMsg (4321); }
static void Pause () // a GarlicDestination takes at most one new session per 200 ms
{
	std::this_thread::sleep_for (std::chrono::milliseconds (i2p::garlic::INCOMING_SESSIONS_MINIMAL_INTERVAL + 50));
}

// a session 'from' would open to 'to', and the one in from's table
static std::shared_ptr<ECIESX25519AEADRatchetSession> Open (TestDest& from, const TestDest& to)
{
	auto s = std::make_shared<ECIESX25519AEADRatchetSession> (&from, false);
	s->SetRemoteStaticKey (g_type, StaticKey (to));
	s->SetDestination (to.GetIdentHash ());
	return s;
}
static std::shared_ptr<ECIESX25519AEADRatchetSession> Held (const TestDest& at, const TestDest& peer)
{
	for (auto s: at.GetECIESx25519SessionsListSync ())
		if (!memcmp (s->GetRemoteStaticKey (), StaticKey (peer), 32))
		{
			assert (s->GetRemoteStaticKeyType () == g_type);
			s->SetDestination (peer.GetIdentHash ());
			return s;
		}
	return nullptr;
}
// delivered: did the payload reach the node behind 'to'
static bool Send (const std::shared_ptr<ECIESX25519AEADRatchetSession>& s, TestDest& to)
{
	int n = to.cloves;
	auto m = s->WrapSingleMessage (Msg ());
	assert (m);
	to.HandleGarlicMessage (m);
	return to.cloves == n + 1;
}
static std::shared_ptr<i2p::I2NPMessage> Copy (const std::shared_ptr<i2p::I2NPMessage>& m)
{
	auto c = i2p::NewI2NPMessage ();
	c->offset = m->offset; c->len = m->len;
	memcpy (c->buf, m->buf, m->len);
	return c;
}
static bool Receive (TestDest& to, const std::shared_ptr<i2p::I2NPMessage>& m)
{
	int n = to.cloves;
	to.HandleGarlicMessage (m);
	return to.cloves > n;
}

static void Run ()
{
	boost::asio::io_context service;
	typedef GarlicDestination::NewSessionDrop Drop;

	// RP1
	{
		TestDest alice (service), bob (service);
		auto ns = Open (bob, alice)->WrapSingleMessage (Msg ()); auto copy = Copy (ns);
		assert (Receive (alice, ns));
		auto s = Held (alice, bob);
		assert (s && alice.GetNumNewSessionEphemeralKeys () == 1);
		int drops = 0;
		for (int age: { 1, 100, 121, 290 })
		{
			g_shift = age;
			assert (!Receive (alice, Copy (copy)));
			assert (Held (alice, bob) == s && alice.GetNumNewSessionDrops (Drop::Replayed) == (uint64_t)++drops);
		}
		assert (alice.GetNumNewSessionDrops (Drop::BadTime) == 0);
		g_shift = 310; // now its time is enough to refuse it
		assert (!Receive (alice, Copy (copy)) && Held (alice, bob) == s);
		assert (alice.GetNumNewSessionDrops (Drop::BadTime) == 1 && alice.GetNumNewSessionDrops (Drop::Replayed) == 4);
		g_shift = 0;
		std::cout << "RP1) a replayed New Session is dropped and counted, the session stays" << std::endl;
	}

	// RP2
	{
		TestDest alice (service), bob (service);
		auto ns = Open (bob, alice)->WrapSingleMessage (Msg ()); auto copy = Copy (ns);
		assert (Receive (alice, ns));
		assert (Send (Held (alice, bob), bob));
		auto a = Held (alice, bob), b = Held (bob, alice);
		int again = 0;
		for (int t = 5; t < 1200; t += 5)
		{
			g_shift = t;
			if (t % 15 == 0) again += Receive (alice, Copy (copy));
			if (t % 45 == 0) { alice.CleanupExpiredTags (); bob.CleanupExpiredTags (); }
			if (t % 10 == 0) assert (Send (Held (alice, bob), bob) && Send (Held (bob, alice), alice));
		}
		assert (!again && Held (alice, bob) == a && Held (bob, alice) == b);
		g_shift = 0;
		std::cout << "RP2) 20 minutes of talk under replays: every message arrives, over the first session" << std::endl;
	}

	// RP3
	for (auto c: { std::make_pair (-290, true), std::make_pair (-310, false), std::make_pair (110, true), std::make_pair (130, false) })
	{
		TestDest alice (service), bob (service);
		g_shift = c.first;
		auto ns = Open (bob, alice)->WrapSingleMessage (Msg ());
		g_shift = 0;
		assert (Receive (alice, ns) == c.second);
		assert ((Held (alice, bob) != nullptr) == c.second);
		assert (alice.GetNumNewSessionDrops (Drop::BadTime) == (c.second ? 0 : 1));
	}
	std::cout << "RP3) a sender's clock 290 s behind or 110 s ahead is accepted, 310 s and 130 s are not" << std::endl;

	// RP4
	{
		uint64_t now = 1800000000;
		uint8_t p[16] = { 0, 0, 4 }; // DateTime, 4 bytes
		htobe32buf (p + 3, now);
		auto recent = [now](const uint8_t * buf, size_t len) { return ECIESX25519AEADRatchetSession::IsNewSessionRecent (buf, len, now); };
		assert (recent (p, 16) && recent (p, 7) && !recent (p, 6) && !recent (p, 0));
		for (auto c: { std::make_pair (-300, true), std::make_pair (-301, false), std::make_pair (120, true), std::make_pair (121, false) })
		{
			htobe32buf (p + 3, now + c.first);
			assert (recent (p, 16) == c.second);
		}
		htobe32buf (p + 3, now);
		p[0] = 11; assert (!recent (p, 16)); // a clove first
		p[0] = 254; assert (!recent (p, 16)); // padding only
		p[0] = 0; p[2] = 3; assert (!recent (p, 16));
		std::cout << "RP4) the payload must start with a DateTime block, -300 ... +120 s" << std::endl;
	}

	// RP5
	{
		TestDest alice (service), bob (service);
		for (int i = 0; i < 3; i++)
		{
			auto ns = Open (bob, alice)->WrapSingleMessage (Msg ()); auto copy = Copy (ns);
			assert (Receive (alice, ns));
			Pause ();
			assert (!Receive (alice, copy)); // the next one comes at once
		}
		assert (alice.GetNumNewSessionEphemeralKeys () == 3 && alice.GetNumNewSessionDrops (Drop::Replayed) == 3);
		std::cout << "RP5) three New Sessions of one peer, each after a replay: every message arrives" << std::endl;

		// RP6
		g_shift = 300 + 120 - 10; alice.CleanupExpiredTags ();
		assert (alice.GetNumNewSessionEphemeralKeys () == 3);
		g_shift = 300 + 120 + 10; alice.CleanupExpiredTags ();
		assert (alice.GetNumNewSessionEphemeralKeys () == 0);
		g_shift = 0;
		std::cout << "RP6) their keys are forgotten after 7 minutes" << std::endl;
	}

	// RP7
	{
		TestDest alice (service), bob (service);
		auto ns = Open (bob, alice)->WrapSingleMessage (Msg ());
		auto altered = Copy (ns);
		altered->buf[altered->len - 1] ^= 1; // the payload's MAC: a hop has the ephemeral key, not this
		assert (!Receive (alice, altered) && alice.GetNumNewSessionEphemeralKeys () == 0);
		assert (Receive (alice, ns) && Held (alice, bob) && alice.GetNumNewSessionEphemeralKeys () == 1);
		std::cout << "RP7) an altered New Session leaves no key, the genuine one is taken" << std::endl;
	}
}

int main ()
{
	Run ();
#if OPENSSL_PQ
	g_type = i2p::data::CRYPTO_KEY_TYPE_ECIES_MLKEM768_X25519_AEAD; // i2pd's default with OpenSSL 3.5
	std::cout << "the same with ML-KEM-768" << std::endl;
	Run ();
#endif
	std::cout << "test-new-session-replay: all checks passed" << std::endl;
	return 0;
}
