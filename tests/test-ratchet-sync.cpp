// i2pd-hardened (from INIM patch 0024): both sides of an ECIES-X25519 session agree on
// it. In-process, no network; the wall clock is moved.
//  SY1) a New Session Reply asks for a response: an empty message goes if nothing else
//       does, and the peer then holds the session as established;
//  SY2) a reply never answered: after 15 s its sender no longer uses the session, but
//       for 3 minutes takes what comes over it (the peer may use its side for 120 s),
//       and then uses it again;
//  SY3) silence after the first exchange, 20 ... 300 s: every message after it arrives,
//       with a response timer (I2CP) and without (the other destinations);
//  SY4) both open a session at the same time, then silence: the same;
//  SY5) the end of a session that is not the one in use leaves that one;
//  SY6) all first replies are lost, more than a New Session has tags for (12): the peer's
//       next New Session after 15 s is replied to, not the one it no longer has;
//  SY7) the first reply comes after the peer has opened a second session: what it sends
//       over the first is taken, and that one is used unless the second is established.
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
static bool Receive (TestDest& to, const std::shared_ptr<i2p::I2NPMessage>& m)
{
	int n = to.cloves;
	to.HandleGarlicMessage (m);
	return to.cloves > n;
}
static uint64_t Now () { return i2p::util::GetSecondsSinceEpoch (); }

// what the response timer (I2CPDestination) does
static bool Respond (const std::shared_ptr<ECIESX25519AEADRatchetSession>& s, TestDest& to)
{
	if (!s || s->IsTerminated () || !s->IsResponseRequired ()) return false;
	auto m = s->WrapSingleMessage (nullptr);
	assert (m);
	int n = to.cloves;
	to.HandleGarlicMessage (m);
	assert (to.cloves == n); // nothing for the node
	return true;
}
static void Silence (TestDest& a, TestDest& b, int seconds)
{
	for (int t = 0; t < seconds; t += 5)
	{
		g_shift += 5;
		if (t % 45 == 40 || t + 5 >= seconds) { a.CleanupExpiredTags (); b.CleanupExpiredTags (); }
	}
}
// the session GetRoutingSession gives: the one in the table, or a new one
class Remote: public i2p::data::RoutingDestination
{
	public:
		Remote (const TestDest& d): m_Dest (d) {}
		std::shared_ptr<const i2p::data::IdentityEx> GetIdentity () const override { return m_Dest.GetIdentity (); }
		i2p::data::CryptoKeyType GetEncryptionType () const override { return g_type; }
		void Encrypt (const uint8_t *, uint8_t * encrypted) const override { memcpy (encrypted, StaticKey (m_Dest), 32); }
		bool IsDestination () const override { return true; }
	private:
		const TestDest& m_Dest;
};
static std::shared_ptr<ECIESX25519AEADRatchetSession> Routing (TestDest& from, const TestDest& to)
{
	return std::dynamic_pointer_cast<ECIESX25519AEADRatchetSession> (from.GetRoutingSession (std::make_shared<Remote> (to), false));
}
static bool Talk (TestDest& from, TestDest& to, bool timer)
{
	auto s = Routing (from, to);
	if (s != Held (from, to)) Pause ();
	bool ok = Send (s, to);
	if (timer) { Respond (Held (to, from), from); Respond (Held (from, to), to); }
	return ok;
}

// both sides open a session at the same time; bob's side of alice's is b0, his own b
struct Crossed
{
	TestDest bob, alice;
	std::shared_ptr<ECIESX25519AEADRatchetSession> a, b, b0;
	Crossed (boost::asio::io_context& service, bool late, bool timer): bob (service), alice (service)
	{
		a = Open (alice, bob); b = Open (bob, alice);
		auto nsA = a->WrapSingleMessage (Msg ()), nsB = b->WrapSingleMessage (Msg ());
		assert (Receive (bob, nsA));
		b0 = Held (bob, alice);
		auto replyA = b0->WrapSingleMessage (Msg ());
		if (late) assert (Receive (alice, replyA)); // established when bob's New Session comes
		assert (Receive (alice, nsB));
		auto replyB = Held (alice, bob)->WrapSingleMessage (Msg ());
		if (!late) assert (Receive (alice, replyA));
		assert (Receive (bob, replyB));
		if (timer) { Respond (a, bob); Respond (b, alice); }
	}
};

static void Run ()
{
	boost::asio::io_context service;

	// SY1
	{
		TestDest alice (service), bob (service);
		auto a = Open (alice, bob);
		assert (Send (a, bob) && !a->IsResponseRequired ());
		auto b = Held (bob, alice);
		assert (b && b->IsResponseRequired () && Send (b, alice) && Held (alice, bob) == a);
		assert (a->IsResponseRequired ());
		assert (Respond (a, bob) && !a->IsResponseRequired ());
		assert (!Respond (b, alice)); // no answer to the answer
		assert (!b->CheckExpired (Now () + 300)); // established: ten minutes, as any session
		assert (Send (b, alice) && Send (a, bob));

		TestDest carol (service); // a message instead of the empty one
		auto c = Open (alice, carol);
		assert (Send (c, carol) && Send (Held (carol, alice), alice) && c->IsResponseRequired ());
		assert (Send (c, carol) && !c->IsResponseRequired () && !Held (carol, alice)->CheckExpired (Now () + 300));
		std::cout << "SY1) a reply is answered, by an empty message or any other; established on both sides" << std::endl;
	}

	// SY2
	for (bool again: { false, true })
	{
		TestDest alice (service), bob (service);
		auto a = Open (alice, bob);
		assert (Send (a, bob));
		auto b = Routing (bob, alice);
		assert (b == Held (bob, alice) && Send (b, alice) && Routing (bob, alice) == b);
		g_shift = i2p::garlic::ECIESX25519_SESSION_ESTABLISH_TIMEOUT + 2;
		if (again) // bob writes first: over a session of his own, alice has hers
		{
			auto b1 = Routing (bob, alice);
			assert (b1 != b);
			Pause ();
			assert (Send (b1, alice) && Held (alice, bob) == a);
		}
		bob.CleanupExpiredTags ();
		assert (!Held (bob, alice) && b->IsTerminated ()); // whoever keeps it asks for another one
		g_shift = i2p::garlic::ECIESX25519_RESTART_TIMEOUT + 2;
		bob.CleanupExpiredTags ();
		assert (a->CanBeRestarted (Now ()) && Send (a, bob)); // the last moment alice would still use hers
		assert (Routing (bob, alice) == b && !b->IsTerminated () && Send (b, alice));
		g_shift = 300; bob.CleanupExpiredTags ();
		assert (Held (bob, alice) == b && Send (a, bob)); // established: ten minutes, as any session
		g_shift = 0;

		TestDest dave (service);
		auto d = Open (alice, dave);
		Pause ();
		assert (Send (d, dave) && Send (Routing (dave, alice), alice) && dave.GetNumIncomingECIESx25519Tags ());
		g_shift = i2p::garlic::ECIESX25519_PREVIOUS_TAGSET_EXPIRATION_TIMEOUT + 2;
		dave.CleanupExpiredTags ();
		assert (!dave.GetNumIncomingECIESx25519Tags ());
		g_shift = 0;
	}
	std::cout << "SY2) a reply never answered: not sent over after 15 s, received over for 3 minutes" << std::endl;

	// SY3
	for (bool timer: { true, false })
		for (int silence: { 20, 60, 100, 130, 300 })
		{
			TestDest alice (service), bob (service);
			assert (Talk (alice, bob, timer) && Talk (bob, alice, timer));
			Silence (alice, bob, silence);
			for (int i = 0; i < 10; i++)
			{
				g_shift += 5;
				assert (Talk (alice, bob, timer) && Talk (bob, alice, timer));
			}
			g_shift = 0;
		}
	std::cout << "SY3) silence of 20 ... 300 s after the first exchange: nothing is lost" << std::endl;

	// SY4
	for (bool timer: { true, false })
		for (bool late: { false, true })
			for (int silence: { 20, 60, 100, 130, 300 })
			{
				Crossed c (service, late, timer);
				Silence (c.alice, c.bob, silence);
				for (int i = 0; i < 10; i++)
				{
					g_shift += 5;
					assert (Talk (c.alice, c.bob, timer) && Talk (c.bob, c.alice, timer));
				}
				g_shift = 0;
			}
	std::cout << "SY4) two sessions opened at the same time, then silence: nothing is lost" << std::endl;

	// SY5
	{
		Crossed c (service, false, true);
		auto held = Held (c.bob, c.alice), other = held == c.b ? c.b0 : c.b;
		assert (held && held != other);
		c.bob.RemoveECIESx25519Session (StaticKey (c.alice), other.get ());
		assert (Held (c.bob, c.alice) == held && !held->IsTerminated ());
		c.bob.RemoveECIESx25519Session (StaticKey (c.alice), held.get ());
		assert (!Held (c.bob, c.alice) && held->IsTerminated ());
		std::cout << "SY5) the end of the session not in use leaves the other; its own end removes it" << std::endl;
	}

	// SY6
	{
		TestDest alice (service), bob (service);
		assert (Send (Open (alice, bob), bob));
		for (int i = 0; i < 20; i++) assert (Routing (bob, alice)->WrapSingleMessage (Msg ())); // lost
		g_shift = i2p::garlic::ECIESX25519_SESSION_ESTABLISH_TIMEOUT + 2;
		Pause ();
		assert (Send (Routing (alice, bob), bob)); // no cleanup in between
		for (int i = 0; i < 20; i++) assert (Send (Routing (bob, alice), alice) && Send (Routing (alice, bob), bob));
		g_shift = 0;
		std::cout << "SY6) the first 20 replies lost: after 15 s the peer's next New Session is the one replied to" << std::endl;
	}

	// SY7
	for (bool established: { false, true })
	{
		TestDest alice (service), bob (service);
		auto a1 = Open (alice, bob), a2 = Open (alice, bob);
		assert (Send (a1, bob));
		auto b1 = Routing (bob, alice);
		auto late = b1->WrapSingleMessage (Msg ());
		g_shift = i2p::garlic::ECIESX25519_SESSION_ESTABLISH_TIMEOUT + 2;
		Pause ();
		assert (Send (a2, bob));
		auto b2 = Routing (bob, alice);
		assert (b2 != b1 && b1->IsTerminated ());
		if (established) assert (Send (b2, alice) && Send (a2, bob));
		assert (Receive (alice, late));
		bob.CleanupExpiredTags ();
		assert (Send (a1, bob));
		assert (Routing (bob, alice) == (established ? b2 : b1) && b1->IsTerminated () == established);
		assert (Send (Routing (bob, alice), alice));
		g_shift = 0;
	}
	std::cout << "SY7) a late reply: what the peer sends over the first session is taken" << std::endl;
}

int main ()
{
	Run ();
#if OPENSSL_PQ
	g_type = i2p::data::CRYPTO_KEY_TYPE_ECIES_MLKEM768_X25519_AEAD; // i2pd's default with OpenSSL 3.5
	std::cout << "the same with ML-KEM-768" << std::endl;
	Run ();
#endif
	std::cout << "test-ratchet-sync: all checks passed" << std::endl;
	return 0;
}
