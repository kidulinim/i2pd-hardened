// i2pd-hardened (from INIM patch 0018): Log::Stop () returns. Upstream Log::Run checked
// m_IsRunning and then waited on the queue without a condition; a Stop ()
// between the two was a lost wakeup and Stop () joined the logging thread
// forever. Seen in INIM as a router that refused to start and never exited.
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <unistd.h>
#include "Log.h"

static int g_Checks = 0;
#define CHECK(x) do { assert (x); g_Checks++; } while (0)

int main ()
{
	char path[] = "/tmp/test-log-stop-XXXXXX";
	int fd = mkstemp (path); assert (fd >= 0); close (fd);
	auto& log = i2p::log::Logger ();
	log.SendTo (path);
	log.SetLogLevel ("debug");

	const int cycles = 150000; // the old check-then-wait hung about once in 3*10^4 cycles here (locally, 2 cores)
	std::atomic<int> done{0};
	std::atomic<bool> finished{false};
	// a lost wakeup hangs Stop () for good: fail instead of hanging the CI job
	std::thread watchdog ([&]()
		{
			int last = -1;
			auto since = std::chrono::steady_clock::now ();
			while (!finished)
			{
				std::this_thread::sleep_for (std::chrono::milliseconds (200));
				int now = done;
				if (now != last) { last = now; since = std::chrono::steady_clock::now (); continue; }
				if (std::chrono::steady_clock::now () - since > std::chrono::seconds (10))
				{
					std::cerr << "test-log-stop: FAIL: Log::Stop () did not return within 10 s (cycle "
						<< now << " of " << cycles << ")" << std::endl;
					_exit (1);
				}
			}
		});

	long maxStopUs = 0;
	for (int i = 0; i < cycles; i++)
	{
		log.Start ();
		for (int k = 0; k <= i % 4; k++)
			LogPrint (eLogInfo, "test-log-stop cycle ", i, " line ", k);
		auto t0 = std::chrono::steady_clock::now ();
		log.Stop ();
		long us = std::chrono::duration_cast<std::chrono::microseconds> (std::chrono::steady_clock::now () - t0).count ();
		if (us > maxStopUs) maxStopUs = us;
		done++;
	}
	finished = true;
	watchdog.join ();
	CHECK (done == cycles);
	std::cout << "L1 " << cycles << " Start/Stop cycles, each with 1-4 lines queued right before Stop (): all returned, longest Stop () "
		<< maxStopUs / 1000.0 << " ms" << std::endl;

	// every line queued before a Stop () is written (the F-7 drain still holds)
	std::ifstream in (path);
	std::stringstream ss; ss << in.rdbuf ();
	const std::string text = ss.str ();
	int lines = 0;
	for (size_t p = text.find ("test-log-stop cycle "); p != std::string::npos; p = text.find ("test-log-stop cycle ", p + 1))
		lines++;
	int expected = 0;
	for (int i = 0; i < cycles; i++) expected += i % 4 + 1;
	CHECK (lines == expected);
	CHECK (text.find ("test-log-stop cycle " + std::to_string (cycles - 1) + " line ") != std::string::npos);
	std::cout << "L2 all " << expected << " queued lines are in the log file, the last cycle's included" << std::endl;

	unlink (path);
	std::cout << "test-log-stop: all checks passed (" << g_Checks << " checks)" << std::endl;
	return 0;
}
