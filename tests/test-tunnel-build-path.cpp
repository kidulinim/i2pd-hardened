// i2pd-hardened: what the first tunnels of a destination are built through (TP1-TP3), and when
// an inbound tunnel gets its successor (TP4-TP6). No network.
//  TP1) with exploratory tunnels: always one of these, however many other destinations
//       have tunnels;
//  TP2) without them: any there is (as before);
//  TP3) exploratory tunnels that failed are not used;
//  TP4) two hours of a pool: its newest inbound tunnel is never older than 465 s, so that a
//       LeaseSet is replaced before floodfills drop it (549 s), and the tunnels do not grow in
//       number, also when two attempts get through;
//  TP5) a new tunnel that cannot be built is tried again every 15 s, twice with the same
//       routers, then with others; not one attempt before 450 s;
//  TP6) no such thing for exploratory tunnels.
#include <cassert>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <vector>
#include "Config.h"
#include "FS.h"
#include "Identity.h"
#include "Log.h"
#include "RouterContext.h"
#include "Timestamp.h"
#include "Tunnel.h"
#include "TunnelPool.h"

using namespace i2p::tunnel;

// counts what a pool asks for and has none to offer
struct NoPeers: public ITunnelPeerSelector
{
	int num = 0;
	bool SelectPeers (Path&, int, bool isInbound) override { if (isInbound) num++; return false; }
};

class Config: public ZeroHopsTunnelConfig
{
	public:
		Config () { m_Next.Randomize (); }
		const i2p::data::IdentHash& GetNextIdentHash () const override { return m_Next; }
		const i2p::data::IdentHash& GetLastIdentHash () const override { return m_Next; }
	private:
		i2p::data::IdentHash m_Next;
};

static std::shared_ptr<TunnelPool> NewPool (int num) // with so many tunnels each way
{
	auto pool = tunnels.CreateTunnelPool (1, 1, num, num, 0, 0, false);
	for (int i = 0; i < num; i++)
	{
		auto in = std::make_shared<InboundTunnel> (std::make_shared<Config> ());
		in->SetTunnelPool (pool);
		in->SetState (eTunnelStateEstablished);
		tunnels.AddInboundTunnel (in);
		auto out = std::make_shared<OutboundTunnel> (std::make_shared<Config> ());
		out->SetTunnelPool (pool);
		out->SetState (eTunnelStateEstablished);
		tunnels.AddOutboundTunnel (out);
	}
	assert ((int)pool->GetInboundTunnelsList ().size () == num && (int)pool->GetOutboundTunnelsList ().size () == num);
	return pool;
}

int main ()
{
	i2p::log::Logger ().SetLogLevel ("none");
	std::vector<std::shared_ptr<TunnelPool> > lanes = { NewPool (3), NewPool (3), NewPool (3) };

	// TP2
	bool isOther[3] = { false, false, false };
	for (int i = 0; i < 300; i++)
	{
		auto in = tunnels.GetNextInboundTunnel (); auto out = tunnels.GetNextOutboundTunnel ();
		assert (in && out);
		for (int n = 0; n < 3; n++) isOther[n] |= in->GetTunnelPool () == lanes[n];
	}
	assert (isOther[0] && isOther[1] && isOther[2]);
	std::cout << "TP2) no exploratory tunnels: any other" << std::endl;

	// TP1
	auto exploratory = NewPool (2);
	tunnels.SetExploratoryPoolForTest (exploratory);
	for (int i = 0; i < 300; i++)
		assert (tunnels.GetNextInboundTunnel ()->GetTunnelPool () == exploratory &&
			tunnels.GetNextOutboundTunnel ()->GetTunnelPool () == exploratory);
	std::cout << "TP1) exploratory tunnels: always one of them" << std::endl;

	// TP3
	for (auto& it: exploratory->GetInboundTunnelsList ()) it->SetState (eTunnelStateFailed);
	for (auto& it: exploratory->GetOutboundTunnelsList ()) it->SetState (eTunnelStateFailed);
	for (int i = 0; i < 300; i++)
		assert (tunnels.GetNextInboundTunnel ()->IsEstablished () && tunnels.GetNextOutboundTunnel ()->IsEstablished ());
	std::cout << "TP3) failed ones are not used" << std::endl;

	// TP4: tunnels without hops are there as soon as they are asked for; they begin at our router,
	// so it needs an identity
	char dir[] = "/tmp/i2pd-tunnels-XXXXXX";
	{
		std::string d = mkdtemp (dir), arg = "--datadir=" + d;
		const char * argv[] = { "test", arg.c_str () };
		i2p::config::Init ();
		i2p::config::ParseCmdline (2, (char **)argv);
		i2p::config::Finalize ();
		i2p::fs::DetectDataDir (d, false);
		i2p::fs::Init ();
		i2p::context.Init ();
	}
	auto start = i2p::util::GetSecondsSinceEpoch ();
	int64_t offset = 0;
	auto setTime = [&](int64_t t) { i2p::util::AdjustTimeOffset (t - offset); offset = t; };
	{
		tunnels.SetExploratoryPoolForTest (nullptr);
		auto pool = tunnels.CreateTunnelPool (0, 0, 2, 0, 0, 0, false);
		auto count = [&pool](bool isWithSuccessor)
		{
			int num = 0;
			for (auto& it: pool->GetInboundTunnelsList ())
				if (it->IsEstablished () && (isWithSuccessor || !it->IsRecreated ())) num++;
			return num;
		};
		int numNew = 0; size_t maxAll = 0;
		std::shared_ptr<InboundTunnel> last;
		pool->CreateTunnels ();
		assert (count (false) == 2);
		for (int t = 0; t < 7200; t += 5)
		{
			setTime (t);
			auto ts = i2p::util::GetSecondsSinceEpoch ();
			assert (ts >= start + t);
			pool->ManageTunnels (ts);
			if (t % 1800 == 455) // and one more attempt got through
				pool->TunnelCreated (std::static_pointer_cast<InboundTunnel>(tunnels.CreateInboundTunnel (nullptr, pool, nullptr)));
			if (!(t % 15)) // what the tunnels' thread does otherwise
				for (auto& it: pool->GetInboundTunnelsList ())
				{
					if (ts > it->GetCreationTime () + TUNNEL_EXPIRATION_TIMEOUT) pool->TunnelExpired (it);
					else if (it->IsEstablished ())
					{
						if (!it->IsRecreated () && ts + TUNNEL_RECREATION_THRESHOLD > it->GetCreationTime () + TUNNEL_EXPIRATION_TIMEOUT)
							it->Recreate ();
						if (ts + TUNNEL_EXPIRATION_THRESHOLD > it->GetCreationTime () + TUNNEL_EXPIRATION_TIMEOUT)
							it->SetState (eTunnelStateExpiring);
					}
				}
			auto newest = pool->GetInboundTunnels (1);
			assert (newest.size () == 1 && ts <= newest[0]->GetCreationTime () + 465);
			if (newest[0] != last) { numNew++; last = newest[0]; }
			assert (count (false) == 2);
			maxAll = std::max (maxAll, pool->GetInboundTunnelsList ().size ());
		}
		assert (numNew >= 7200/465 && numNew <= 40 && maxAll <= 6);
		std::cout << "TP4) two hours: " << numNew << " times a new one in time, never more than " << maxAll << " tunnels" << std::endl;
		setTime (0);
	}

	// TP5
	{
		auto pool = NewPool (2); // one hop, nobody to build with
		NoPeers nobody; pool->SetCustomPeerSelector (&nobody);
		int before = -1;
		for (int t = 0; t < 545; t++)
		{
			setTime (t);
			pool->RenewInboundTunnel (i2p::util::GetSecondsSinceEpoch ());
			if (t == 449) before = nobody.num;
		}
		// 450 and 465 with the same routers (these test tunnels name none), then 480 ... 540
		assert (!before && nobody.num == 5);
		int recreated = 0;
		for (auto& it: pool->GetInboundTunnelsList ()) if (it->IsRecreated ()) recreated++;
		assert (recreated == 1);
		std::cout << "TP5) not built: tried again every 15 s" << std::endl;

		// TP6
		tunnels.SetExploratoryPoolForTest (pool);
		setTime (700);
		pool->RenewInboundTunnel (i2p::util::GetSecondsSinceEpoch ());
		tunnels.SetExploratoryPoolForTest (nullptr);
		assert (nobody.num == 5);
		pool->UnsetCustomPeerSelector ();
		setTime (0);
		std::cout << "TP6) exploratory tunnels: as before" << std::endl;
	}

	std::filesystem::remove_all (dir);
	std::cout << "test-tunnel-build-path: all checks passed" << std::endl;
	return 0;
}
