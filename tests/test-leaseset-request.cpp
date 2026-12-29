// i2pd-hardened: how a destination asks floodfills for LeaseSets. On the loopback interface;
// the floodfills are made up and answer nobody.
//  LR1) no tunnel to use, one floodfill known, or none, or several: the request fails, the caller is
//       told once (before: a null pointer with one);
//  LR2) a destination found by its b33 address: its LeaseSet comes encrypted and is found by
//       the identity hash too;
//  LR3) in the last seconds of that LeaseSet the next one is asked for by the blinded hash of
//       the day, at most every two seconds, and takes the old one's place;
//  LR4) after its end, by the identity hash: also asked for by the blinded one. The identity
//       hash, which the blinded one hides, was in no lookup (before: in both);
//  LR5) any other destination is asked for by its identity hash.
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>
#include <unistd.h>
#include <openssl/rand.h>
#include "Blinding.h"
#include "Config.h"
#include "Destination.h"
#include "FS.h"
#include "Identity.h"
#include "LeaseSet.h"
#include "Log.h"
#include "NetDb.hpp"
#include "RouterContext.h"
#include "Timestamp.h"
#include "Transports.h"
#include "Tunnel.h"
#include "TunnelPool.h"

using namespace i2p::data;
typedef std::vector<uint8_t> Bytes;

static int g_Checks = 0;
#define CHECK(x) do { if (!(x)) { std::cerr << __LINE__ << ": " #x << std::endl; _exit (1); } g_Checks++; } while (0)

static PrivateKeys NewKeys ()
{
	return PrivateKeys::CreateRandomKeys (SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519, CRYPTO_KEY_TYPE_ECIES_X25519_AEAD);
}

static void NewFloodfill () // on the loopback, nobody listens there
{
	static int n = 0; n++;
	auto keys = NewKeys ();
	Bytes b (keys.GetPublic ()->GetFullLen ());
	keys.GetPublic ()->ToBuffer (b.data (), b.size ());
	auto put16 = [&](int v) { b.push_back (v >> 8); b.push_back (v & 0xFF); };
	auto str = [](Bytes& to, const std::string& s) { to.push_back (s.size ()); to.insert (to.end (), s.begin (), s.end ()); };
	auto mapping = [&](const std::map<std::string, std::string>& m)
	{
		Bytes p;
		for (auto& it: m) { str (p, it.first); p.push_back ('='); str (p, it.second); p.push_back (';'); }
		put16 (p.size ());
		b.insert (b.end (), p.begin (), p.end ());
	};
	uint64_t ts = i2p::util::GetMillisecondsSinceEpoch ();
	for (int i = 7; i >= 0; i--) b.push_back (ts >> (8*i));
	b.push_back (1);
	uint8_t s[32], iv[16]; RAND_bytes (s, 32); s[31] &= 0x7F; RAND_bytes (iv, 16);
	b.push_back (3);
	for (int j = 0; j < 8; j++) b.push_back (0);
	str (b, "NTCP2");
	mapping ({ { "s", ByteStreamToBase64 (s, 32) }, { "v", "2" }, { "caps", "4" }, { "i", ByteStreamToBase64 (iv, 16) },
		{ "host", "127.1.0." + std::to_string (n) }, { "port", "9" } });
	b.push_back (0);
	mapping ({ { "caps", "XfR" }, { "netId", "2" }, { "router.version", "0.9.66" } });
	Bytes sig (keys.GetSignatureLen ());
	keys.Sign (b.data (), b.size (), sig.data ());
	b.insert (b.end (), sig.begin (), sig.end ());
	auto r = netdb.AddRouterInfo (b.data (), b.size ());
	CHECK (r && r->IsDeclaredFloodfill ());
}

class TestDest: public i2p::client::ClientDestination
{
	public:

		using ClientDestination::ClientDestination;
		void Store (const IdentHash& key, std::shared_ptr<const LocalLeaseSet> ls) // as a floodfill's answer
		{
			Bytes b (i2p::DATABASE_STORE_HEADER_SIZE + ls->GetBufferLen ());
			memcpy (b.data () + i2p::DATABASE_STORE_KEY_OFFSET, key, 32);
			b[i2p::DATABASE_STORE_TYPE_OFFSET] = ls->GetStoreType ();
			memset (b.data () + i2p::DATABASE_STORE_REPLY_TOKEN_OFFSET, 0, 4);
			memcpy (b.data () + i2p::DATABASE_STORE_HEADER_SIZE, ls->GetBuffer (), ls->GetBufferLen ());
			Run ([&]() { HandleCloveI2NPMessage (i2p::eI2NPDatabaseStore, b.data (), b.size (), 0, nullptr); });
		}
		void Run (std::function<void ()> f) // in its thread
		{
			boost::asio::post (GetService (), boost::asio::use_future ([&f]() { f (); })).get ();
		}
};

static std::string g_Log;
static int Count (const std::string& what, const std::string& hash) // lines of the log with both
{
	std::ifstream f (g_Log); std::string line; int num = 0;
	while (std::getline (f, line)) if (line.find (what) != std::string::npos && line.find (hash) != std::string::npos) num++;
	return num;
}

static void Sleep (int ms) { std::this_thread::sleep_for (std::chrono::milliseconds (ms)); }

int main ()
{
	char dir[] = "/tmp/i2pd-request-XXXXXX";
	std::string d = mkdtemp (dir), datadir = "--datadir=" + d, seed = "--reseed.zipfile=" + d + "/none.zip"; // nothing is asked of the clearnet
	const char * argv[] = { "test", datadir.c_str (), seed.c_str (), "--reseed.threshold=0", "--address4=127.0.0.1" };
	i2p::config::Init ();
	i2p::config::ParseCmdline (sizeof (argv)/sizeof (argv[0]), (char **)argv);
	i2p::config::Finalize ();
	i2p::fs::DetectDataDir (d, false);
	i2p::fs::Init ();
	g_Log = d + "/log";
	i2p::log::Logger ().SendTo (g_Log);
	i2p::log::Logger ().SetLogLevel ("debug");
	i2p::log::Logger ().Start ();
	i2p::context.Init ();
	i2p::transport::InitTransports ();
	i2p::transport::transports.SetCheckReserved (false);
	netdb.Start ();
	i2p::transport::transports.Start (true, false);
	i2p::transport::transports.RestrictRoutesToRouters ({ NewKeys ().GetPublic ()->GetIdentHash () }); // nothing leaves, no request ends early

	boost::asio::io_context service;
	auto work = boost::asio::make_work_guard (service);
	std::thread thread ([&service]() { service.run (); });
	auto dest = std::make_shared<TestDest> (service, NewKeys (), false, nullptr);
	dest->Start ();
	auto pool = dest->GetTunnelPool ();
	CHECK (pool);

	std::atomic<int> called{0};
	std::shared_ptr<const LeaseSet> last;
	auto complete = [&](std::shared_ptr<const LeaseSet> ls) { last = ls; called++; };
	auto wait = [&](int num) { for (int i = 0; i < 300 && called < num; i++) Sleep (10); Sleep (50); };

	auto in = std::make_shared<i2p::tunnel::ZeroHopsInboundTunnel> ();
	in->SetTunnelPool (pool); in->SetState (i2p::tunnel::eTunnelStateEstablished);
	pool->TunnelCreated (in);
	auto out = std::make_shared<i2p::tunnel::ZeroHopsOutboundTunnel> ();
	out->SetTunnelPool (pool); out->SetState (i2p::tunnel::eTunnelStateEstablished);
	pool->TunnelCreated (out);

	// LR1
	for (int i = 0; i < 300 && !dest->IsReady (); i++) Sleep (10);
	CHECK (dest->IsReady ());
	in->SetState (i2p::tunnel::eTunnelStateExpiring); out->SetState (i2p::tunnel::eTunnelStateExpiring); // there, but not for new messages
	for (int i = 0; i < 6; i++)
	{
		if (i) NewFloodfill ();
		CHECK (netdb.GetNumFloodfills () == i);
		called = 0;
		CHECK (dest->RequestDestination (NewKeys ().GetPublic ()->GetIdentHash (), complete));
		wait (1);
		CHECK (called == 1 && !last);
	}
	in->SetState (i2p::tunnel::eTunnelStateEstablished); out->SetState (i2p::tunnel::eTunnelStateEstablished);
	std::cout << "LR1) no tunnel to use, however many floodfills are known: not found, the caller is told once" << std::endl;

	auto keys = NewKeys (); // of a service behind an Encrypted LeaseSet2
	auto ident = keys.GetPublic ()->GetIdentHash ();
	auto blinded = std::make_shared<BlindedPublicKey> (keys.GetPublic ());
	auto storeHash = blinded->GetStoreHash ();
	auto encryptionKey = std::make_shared<i2p::crypto::LocalEncryptionKey> (CRYPTO_KEY_TYPE_ECIES_X25519_AEAD);
	encryptionKey->GenerateKeys ();
	auto newLeaseSet = [&](int seconds) // that ends so soon
	{
		auto now = i2p::util::GetSecondsSinceEpoch ();
		auto tunnel = std::make_shared<i2p::tunnel::ZeroHopsInboundTunnel> ();
		tunnel->SetCreationTime (now + seconds - i2p::tunnel::TUNNEL_EXPIRATION_TIMEOUT + i2p::tunnel::TUNNEL_EXPIRATION_THRESHOLD);
		auto inner = std::make_shared<LocalLeaseSet2> (NETDB_STORE_TYPE_STANDARD_LEASESET2, keys,
			LocalLeaseSet2::EncryptionKeys { encryptionKey },
			std::vector<std::shared_ptr<i2p::tunnel::InboundTunnel> > { tunnel }, true, now, true);
		return std::make_shared<LocalEncryptedLeaseSet2> (inner, keys);
	};
	auto endOf = [](std::shared_ptr<const LeaseSet> ls) { return (int64_t)ls->GetExpirationTime () - (int64_t)i2p::util::GetMillisecondsSinceEpoch (); };

	// LR2
	called = 0;
	CHECK (!dest->FindLeaseSet (ident));
	CHECK (dest->RequestDestinationWithEncryptedLeaseSet (blinded, complete));
	auto first = newLeaseSet (11);
	CHECK (first->GetStoreHash () == storeHash);
	dest->Store (storeHash, first);
	wait (1);
	CHECK (called == 1 && last && last->GetIdentHash () == ident);
	auto ls = dest->FindLeaseSet (ident);
	CHECK (ls && !ls->ExpiresSoon ());
	std::cout << "LR2) found by the b33 address, " << endOf (ls)/1000 << " s left" << std::endl;

	// LR3
	while (endOf (ls) > 4500) Sleep (20); // ExpiresSoon is true from 5 s on
	for (int i = 0; i < 50; i++) CHECK (dest->FindLeaseSet (ident)); // it is used to its end
	dest->Run ([]() {});
	dest->Store (storeHash, newLeaseSet (10)); // taken only if it has been asked for
	auto next = dest->FindLeaseSet (ident);
	CHECK (next && next->GetExpirationTime () > ls->GetExpirationTime ());
	std::cout << "LR3) its next LeaseSet is asked for by the blinded hash, and takes its place" << std::endl;

	// LR4
	const std::string asked = "Request of LeaseSet"; // "... is pending already": who asks in between is told what was asked for
	auto whatIsAsked = [&](const IdentHash& h) { dest->RequestDestination (h); dest->Run ([]() {}); };
	while (endOf (next) > -1000) Sleep (100);
	CHECK (!dest->FindLeaseSet (ident));
	whatIsAsked (ident); whatIsAsked (ident);
	Sleep (300);
	CHECK (Count (asked, storeHash.ToBase64 ()) >= 1);
	CHECK (Count ("Request", ident.ToBase64 ()) == 0 && Count ("Request", ident.ToBase32 ()) == 0);
	std::cout << "LR4) after its end too; the identity hash was in no lookup" << std::endl;

	// LR5
	auto other = NewKeys ().GetPublic ()->GetIdentHash ();
	whatIsAsked (other); whatIsAsked (other);
	Sleep (300);
	CHECK (Count (asked, other.ToBase64 ()) >= 1);
	std::cout << "LR5) other destinations: by the identity hash" << std::endl;

	dest->Stop ();
	work.reset (); service.stop (); thread.join ();
	i2p::transport::transports.Stop ();
	netdb.Stop ();
	i2p::log::Logger ().Stop ();
	std::filesystem::remove_all (d);
	std::cout << "test-leaseset-request: all checks passed (" << g_Checks << ")" << std::endl;
	return 0;
}
