// i2pd-hardened: a LeaseSet is published as soon as it can be. On the loopback interface; the
// floodfills are made up and answer nobody.
//  LP1) while a tunnel is missing it is tried again after 0.7 s, then after twice as long every
//       time, never more than 11.2 s; the tunnel that comes is used by the next attempt;
//  LP2) a floodfill that does not confirm is followed by another one at once, three times, not
//       after twenty seconds;
//  LP3) a second LeaseSet within 20 s waits for the rest of the 20 s, however often it is asked
//       for meanwhile (a whole interval began anew with every tunnel).
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <regex>
#include <string>
#include <thread>
#include <vector>
#include <unistd.h>
#include <openssl/rand.h>
#include "Config.h"
#include "Destination.h"
#include "FS.h"
#include "Identity.h"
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

static void NewFloodfill (int n) // on the loopback, nobody listens there
{
	auto keys = PrivateKeys::CreateRandomKeys (SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519, CRYPTO_KEY_TYPE_ECIES_X25519_AEAD);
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
		{ "host", "127.1.0." + std::to_string (n + 1) }, { "port", "9" } });
	b.push_back (0);
	mapping ({ { "caps", "XfR" }, { "netId", "2" }, { "router.version", "0.9.66" } });
	Bytes sig (keys.GetSignatureLen ());
	keys.Sign (b.data (), b.size (), sig.data ());
	b.insert (b.end (), sig.begin (), sig.end ());
	auto r = netdb.AddRouterInfo (b.data (), b.size ());
	CHECK (r && r->IsDeclaredFloodfill ());
}

static std::string g_Log;
static std::vector<int> All (const std::string& what) // the numbers in these lines of the log
{
	std::ifstream f (g_Log); std::string line; std::vector<int> v; std::smatch m;
	while (std::getline (f, line)) if (std::regex_search (line, m, std::regex (what))) v.push_back (m.size () > 1 ? std::stoi (m[1]) : 0);
	return v;
}

static void Sleep (int ms) { std::this_thread::sleep_for (std::chrono::milliseconds (ms)); }

int main ()
{
	char dir[] = "/tmp/i2pd-publish-XXXXXX";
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
	for (int i = 0; i < 8; i++) NewFloodfill (i);
	i2p::transport::transports.Start (true, true);

	boost::asio::io_context service;
	auto work = boost::asio::make_work_guard (service);
	std::thread thread ([&service]() { service.run (); });
	auto keys = PrivateKeys::CreateRandomKeys (SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519, CRYPTO_KEY_TYPE_ECIES_X25519_AEAD);
	auto dest = std::make_shared<i2p::client::ClientDestination> (service, keys, true, nullptr);
	dest->Start ();
	auto pool = dest->GetTunnelPool ();
	CHECK (pool);

	const std::string RETRY = "not ready\\. Try publishing again after (\\d+) milliseconds", PUBLISH = "Destination: Publish LeaseSet of", WAIT = "too fast\\. Wait for (\\d+) seconds";
	// LP1
	auto in = std::make_shared<i2p::tunnel::ZeroHopsInboundTunnel> ();
	in->SetTunnelPool (pool); in->SetState (i2p::tunnel::eTunnelStateEstablished);
	pool->TunnelCreated (in); // the first inbound tunnel makes a LeaseSet
	Sleep (6000);
	CHECK (All (PUBLISH).empty ());
	CHECK (All (RETRY) == std::vector<int> ({ 700, 1400, 2800, 5600 })); // at 0, 0.7, 2.1, 4.9 s
	auto out = std::make_shared<i2p::tunnel::ZeroHopsOutboundTunnel> ();
	out->SetTunnelPool (pool); out->SetState (i2p::tunnel::eTunnelStateEstablished);
	pool->TunnelCreated (out);
	Sleep (6000); // the fifth is at 10.5 s
	CHECK (!All (PUBLISH).empty () && All (RETRY).size () == 4);
	std::cout << "LP1) tried again after 0.7, 1.4, 2.8, 5.6 s, published when the tunnel was there" << std::endl;

	// LP2
	Sleep (6000); // the first at 10.5 s, then every 1.4 s
	CHECK (All (PUBLISH).size () == 1 + i2p::client::PUBLISH_MAX_UNCONFIRMED);
	std::cout << "LP2) not confirmed: three more floodfills, one after another" << std::endl;

	// LP3
	size_t num = All (WAIT).size ();
	for (int i = 0; i < 4; i++) { dest->SetLeaseSetUpdated (true); Sleep (1500); }
	auto waits = All (WAIT);
	CHECK (waits.size () >= num + 2);
	for (size_t i = num; i < waits.size (); i++) CHECK (waits[i] > 0 && waits[i] < i2p::client::PUBLISH_MIN_INTERVAL);
	CHECK (waits.back () <= waits[num] - 3);
	std::cout << "LP3) within 20 s only the rest of them is waited for" << std::endl;

	dest->Stop ();
	work.reset (); service.stop (); thread.join ();
	i2p::transport::transports.Stop ();
	netdb.Stop ();
	i2p::log::Logger ().Stop ();
	std::cout << "test-leaseset-publish: all checks passed (" << g_Checks << ")" << std::endl;
	return 0;
}
