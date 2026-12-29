/*
* Copyright (c) 2013-2026, The PurpleI2P Project
*
* This file is part of Purple i2pd project and licensed under BSD3
*
* See full license text in LICENSE file at top of project tree
*/

#ifndef QUEUE_H__
#define QUEUE_H__

#include <list>
#include <mutex>
#include <thread>
#include <condition_variable>
#include <functional>
#include <utility>

namespace i2p
{
namespace util
{
	template<typename Element>
	class Queue
	{
		public:

			void Put (Element e)
			{
				std::unique_lock<std::mutex> l(m_QueueMutex);
				m_Queue.push_back (std::move(e));
				m_NonEmpty.notify_one ();
			}

			void Put (std::list<Element>& list)
			{
				if (!list.empty ())
				{
					std::unique_lock<std::mutex> l(m_QueueMutex);
					m_Queue.splice (m_Queue.end (), list);
					m_NonEmpty.notify_one ();
				}
			}

			Element GetNext ()
			{
				std::unique_lock<std::mutex> l(m_QueueMutex);
				auto el = GetNonThreadSafe ();
				if (!el)
				{
					m_NonEmpty.wait (l);
					el = GetNonThreadSafe ();
				}
				return el;
			}

			Element GetNextWithTimeout (int usec)
			{
				std::unique_lock<std::mutex> l(m_QueueMutex);
				auto el = GetNonThreadSafe ();
				if (!el)
				{
					m_NonEmpty.wait_for (l, std::chrono::milliseconds (usec));
					el = GetNonThreadSafe ();
				}
				return el;
			}

			void Wait ()
			{
				std::unique_lock<std::mutex> l(m_QueueMutex);
				m_NonEmpty.wait (l);
			}

			// true if there is something in the queue. i2pd-hardened: what came while the
			// reader was busy with the last elements has been notified already and nobody heard
			// it; it must not wait for the next element, or for one that comes after a timeout
			bool Wait (int sec, int usec)
			{
				std::unique_lock<std::mutex> l(m_QueueMutex);
				if (m_Queue.empty ())
					m_NonEmpty.wait_for (l, std::chrono::seconds (sec) + std::chrono::milliseconds (usec));
				return !m_Queue.empty ();
			}

			bool IsEmpty ()
			{
				std::unique_lock<std::mutex> l(m_QueueMutex);
				return m_Queue.empty ();
			}

			size_t GetSize () const
			{
				std::unique_lock<std::mutex> l(m_QueueMutex);
				return m_Queue.size ();
			}

			// i2pd-hardened: wait until an element is queued or stop () is true, both
			// checked under the queue mutex; with WakeUp () taking the same mutex a stop
			// request cannot slip in between the check and the wait
			template<typename Pred>
			void WaitUntil (Pred stop)
			{
				std::unique_lock<std::mutex> l(m_QueueMutex);
				m_NonEmpty.wait (l, [this, &stop]() { return !m_Queue.empty () || stop (); });
			}

			void WakeUp ()
			{
				std::unique_lock<std::mutex> l(m_QueueMutex); // i2pd-hardened, see WaitUntil
				m_NonEmpty.notify_all ();
			}

			Element Get ()
			{
				std::unique_lock<std::mutex> l(m_QueueMutex);
				return GetNonThreadSafe ();
			}

			Element Peek ()
			{
				std::unique_lock<std::mutex> l(m_QueueMutex);
				return GetNonThreadSafe (true);
			}

			void GetWholeQueue (std::list<Element>& queue)
			{
				if (!queue.empty ())
				{
					std::list<Element> newQueue;
					queue.swap (newQueue);
				}
				{
					std::unique_lock<std::mutex> l(m_QueueMutex);
					m_Queue.swap (queue);
				}
			}

		private:

			Element GetNonThreadSafe (bool peek = false)
			{
				if (!m_Queue.empty ())
				{
					auto el = m_Queue.front ();
					if (!peek)
						m_Queue.pop_front ();
					return el;
				}
				return nullptr;
			}

		private:

			std::list<Element> m_Queue;
			mutable std::mutex m_QueueMutex;
			std::condition_variable m_NonEmpty;
	};
}
}

#endif
