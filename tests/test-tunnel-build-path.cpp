// i2pd-hardened: what the first tunnels of a destination are built through. No network.
//  TP1) with exploratory tunnels: always one of these, however many other destinations
//       have tunnels;
//  TP2) without them: any there is (as before);
//  TP3) exploratory tunnels that failed are not used.
#include <cassert>
#include <iostream>
#include <memory>
#include <vector>
#include "Identity.h"
#include "Log.h"
#include "Tunnel.h"
#include "TunnelPool.h"

using namespace i2p::tunnel;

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

	std::cout << "test-tunnel-build-path: all checks passed" << std::endl;
	return 0;
}
