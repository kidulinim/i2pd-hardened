// i2pd-hardened: Queue::Wait (sec, usec) and what is queued while its reader is busy. The reader
// is the loop of Tunnels::Run, TransitTunnels::Run and NetDb::Run: wait, take the whole queue,
// handle it, do something else.
//  QW1) something is there already: true at once;
//  QW2) nothing comes: false after the time given; WakeUp ends the wait;
//  QW3) two elements a moment apart, the second while the first is handled, 40 times: each
//       is handled at once (before: the second only when the next one came);
//  QW4) Tunnels::Run: what a tunnel gathers from its messages is sent on at the end of the
//       batch also if something else, or an expired message, comes last.
#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <iostream>
#include <list>
#include <memory>
#include <thread>
#include "I2NPProtocol.h"
#include "I2PEndian.h"
#include "Log.h"
#include "Queue.h"
#include "Transports.h"
#include "Tunnel.h"
#include "TunnelPool.h"

typedef std::chrono::steady_clock Clock;
typedef std::shared_ptr<Clock::time_point> Element; // when it was queued

static double Ms (Clock::duration d) { return std::chrono::duration<double, std::milli> (d).count (); }

class Config: public i2p::tunnel::ZeroHopsTunnelConfig
{
	public:
		Config () { m_Next.Randomize (); }
		const i2p::data::IdentHash& GetNextIdentHash () const override { return m_Next; }
		const i2p::data::IdentHash& GetLastIdentHash () const override { return m_Next; }
	private:
		i2p::data::IdentHash m_Next;
};

class GatheringTunnel: public i2p::tunnel::InboundTunnel // as a transit tunnel does
{
	public:
		GatheringTunnel (): InboundTunnel (std::make_shared<Config> ()) {}
		void HandleTunnelDataMsg (std::shared_ptr<i2p::I2NPMessage>&& msg) override { gathered++; }
		void FlushTunnelDataMsgs () override { sent += gathered.exchange (0); }
		std::atomic<int> gathered{0}, sent{0};
};

static std::shared_ptr<i2p::I2NPMessage> Msg (i2p::I2NPMessageType type, uint32_t tunnelID, bool isExpired = false)
{
	auto m = i2p::NewI2NPTunnelMessage (false);
	memset (m->GetPayload (), 0, i2p::tunnel::TUNNEL_DATA_MSG_SIZE);
	htobe32buf (m->GetPayload (), tunnelID);
	m->len += i2p::tunnel::TUNNEL_DATA_MSG_SIZE;
	m->FillI2NPMessageHeader (type, 12345);
	if (isExpired) m->SetExpiration (1000);
	return m;
}

int main ()
{
	i2p::log::Logger ().SetLogLevel ("none");
	i2p::util::Queue<Element> queue;

	// QW1
	queue.Put (std::make_shared<Clock::time_point> (Clock::now ()));
	auto t = Clock::now ();
	assert (queue.Wait (2, 0));
	assert (Ms (Clock::now () - t) < 500);
	std::list<Element> all;
	queue.GetWholeQueue (all);
	assert (all.size () == 1);
	std::cout << "QW1) queued before the wait: not waited for" << std::endl;

	// QW2
	t = Clock::now ();
	assert (!queue.Wait (0, 200));
	auto ms = Ms (Clock::now () - t);
	assert (ms > 150 && ms < 1000);
	std::thread waker ([&queue]() { std::this_thread::sleep_for (std::chrono::milliseconds (100)); queue.WakeUp (); });
	t = Clock::now ();
	assert (!queue.Wait (5, 0));
	assert (Ms (Clock::now () - t) < 2000);
	waker.join ();
	std::cout << "QW2) nothing comes: false after its time, or when woken up" << std::endl;

	// QW3
	std::atomic<bool> isRunning{true};
	std::atomic<int> num{0};
	double longest = 0;
	int late = 0; // more than half of the pause to the next pair
	std::thread reader ([&]()
		{
			std::list<Element> msgs;
			while (isRunning)
			{
				if (queue.Wait (1, 0))
				{
					queue.GetWholeQueue (msgs);
					while (!msgs.empty ())
					{
						auto ms = Ms (Clock::now () - *msgs.front ());
						longest = std::max (longest, ms);
						if (ms > 75) late++;
						msgs.pop_front ();
						std::this_thread::sleep_for (std::chrono::milliseconds (2)); // handles it
						num++;
					}
				}
			}
		});
	for (int i = 0; i < 40; i++)
	{
		queue.Put (std::make_shared<Clock::time_point> (Clock::now ()));
		std::this_thread::sleep_for (std::chrono::milliseconds (1));
		queue.Put (std::make_shared<Clock::time_point> (Clock::now ()));
		std::this_thread::sleep_for (std::chrono::milliseconds (150)); // nothing else for a while
	}
	std::this_thread::sleep_for (std::chrono::milliseconds (100));
	int handled = num;
	isRunning = false;
	queue.WakeUp ();
	reader.join ();
	std::cout << "QW3) " << handled << " of 80 handled, " << late << " late, the longest wait " << longest << " ms" << std::endl;
	assert (handled == 80 && late <= 4); // a few: a busy machine

	// QW4
	{
		using namespace i2p::tunnel;
		i2p::transport::transports.SetOnline (false); // nothing is built or managed
		tunnels.Start ();
		std::this_thread::sleep_for (std::chrono::milliseconds (1200)); // it begins after a second
		auto pool = tunnels.CreateTunnelPool (1, 1, 1, 1, 0, 0, false);
		auto a = std::make_shared<GatheringTunnel> (), b = std::make_shared<GatheringTunnel> ();
		for (auto& it: { a, b })
		{
			it->SetTunnelPool (pool);
			it->SetState (eTunnelStateEstablished);
			tunnels.AddInboundTunnel (it);
		}
		auto post = [&](std::list<std::shared_ptr<i2p::I2NPMessage> > msgs, int wantA, int wantB)
		{
			int sentA = a->sent, sentB = b->sent;
			tunnels.PostTunnelData (msgs);
			std::this_thread::sleep_for (std::chrono::milliseconds (300));
			assert (a->sent - sentA == wantA && b->sent - sentB == wantB && !a->gathered && !b->gathered);
		};
		auto data = [](std::shared_ptr<GatheringTunnel> t) { return Msg (i2p::eI2NPTunnelData, t->GetTunnelID ()); };
		post ({ data (a), data (a) }, 2, 0);
		post ({ data (a), data (b), data (a) }, 2, 1);
		post ({ data (a), Msg (i2p::eI2NPShortTunnelBuildReply, 0) }, 1, 0); // stayed before
		post ({ data (a), data (b), Msg (i2p::eI2NPShortTunnelBuildReply, 0), data (a) }, 2, 1); // b's stayed
		post ({ data (b), Msg (i2p::eI2NPTunnelData, b->GetTunnelID (), true) }, 0, 1); // stayed
		post ({ data (b), Msg (i2p::eI2NPTunnelData, 777) }, 0, 1); // no such tunnel
		tunnels.Stop ();
		std::cout << "QW4) what a tunnel has gathered is sent whatever comes after it" << std::endl;
	}

	std::cout << "test-queue-wait: all checks passed" << std::endl;
	return 0;
}
