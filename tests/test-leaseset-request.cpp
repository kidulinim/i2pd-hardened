// i2pd-hardened: how a destination asks floodfills for LeaseSets. On the loopback interface;
// the floodfills are made up and answer nobody.
//  LR1) no tunnel to use, one floodfill known, or none, or several: the request fails, the caller is
//       told once (before: a null pointer with one).
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>
#include <unistd.h>
#include <openssl/rand.h>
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
	i2p::log::Logger ().SetLogLevel ("none");
	i2p::context.Init ();
	i2p::transport::InitTransports ();
	i2p::transport::transports.SetCheckReserved (false);
	netdb.Start ();
	i2p::transport::transports.Start (true, false);
	i2p::transport::transports.RestrictRoutesToRouters ({ NewKeys ().GetPublic ()->GetIdentHash () }); // nothing leaves, no request ends early

	boost::asio::io_context service;
	auto work = boost::asio::make_work_guard (service);
	std::thread thread ([&service]() { service.run (); });
	auto dest = std::make_shared<i2p::client::ClientDestination> (service, NewKeys (), false, nullptr);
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

	dest->Stop ();
	work.reset (); service.stop (); thread.join ();
	i2p::transport::transports.Stop ();
	netdb.Stop ();
	std::filesystem::remove_all (d);
	std::cout << "test-leaseset-request: all checks passed (" << g_Checks << ")" << std::endl;
	return 0;
}
