// i2pd-hardened: two destinations without tunnels and network for test-ratchet-reply-keys,
// test-ratchet-order and test-ratchet-talk. Garlic messages are passed by hand, as I2CP does it: every
// message asks the destination for a session.
#ifndef RATCHET_PEERS_H__
#define RATCHET_PEERS_H__

#include <cstdlib>
#include <cstring>
#include <iostream>
#include <list>
#include <map>
#include <memory>
#include <string>
#include <vector>
#include "Crypto.h"
#include "PostQuantum.h"
#include "I2PEndian.h"
#include "I2NPProtocol.h"
#include "Identity.h"
#include "Timestamp.h"
#include "Destination.h"
#include "ECIESX25519AEADRatchetSession.h"

// works with NDEBUG too, says where
#define CHECK(x) do { if (!(x)) { std::cerr << __FILE__ << ":" << __LINE__ << ": failed: " << #x << std::endl; exit (1); } } while (0)

typedef std::vector<uint8_t> Bytes;
typedef std::shared_ptr<i2p::I2NPMessage> Msg;
typedef std::shared_ptr<i2p::garlic::ECIESX25519AEADRatchetSession> Session;

// what a LeaseSet tells about the peer: its static key
struct Remote: public i2p::data::RoutingDestination
{
	std::shared_ptr<const i2p::data::IdentityEx> ident;
	i2p::data::CryptoKeyType type;
	uint8_t key[32];

	std::shared_ptr<const i2p::data::IdentityEx> GetIdentity () const override { return ident; }
	void Encrypt (const uint8_t *, uint8_t * encrypted) const override { memcpy (encrypted, key, 32); }
	bool IsDestination () const override { return true; }
	i2p::data::CryptoKeyType GetEncryptionType () const override { return type; }
};

class Peer: public i2p::client::ClientDestination
{
	public:

		Peer (boost::asio::io_context& service, const i2p::util::Mapping * params, i2p::data::CryptoKeyType type):
			ClientDestination (service, i2p::data::PrivateKeys::CreateRandomKeys (
				i2p::data::SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519, i2p::data::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD), false, params),
			m_Type (type) {}

		static std::shared_ptr<Peer> Create (boost::asio::io_context& service, i2p::data::CryptoKeyType type, int numTags = 0)
		{
			i2p::util::Mapping params;
			params.Insert (i2p::client::I2CP_PARAM_LEASESET_ENCRYPTION_TYPE, std::to_string (type));
			auto peer = std::make_shared<Peer> (service, &params, type);
			peer->SetNumRatchetInboundTags (numTags);
			Destinations ()[peer->AsRemote ()->key] = peer->GetIdentHash ();
			return peer;
		}

		std::shared_ptr<Remote> AsRemote () const
		{
			auto remote = std::make_shared<Remote> ();
			remote->ident = GetIdentity (); remote->type = m_Type;
			memcpy (remote->key, GetEncryptionPublicKey (m_Type), 32);
			return remote;
		}

		// the session messages to the peer are sent with, null if there is none
		Session With (const Peer& other)
		{
			auto remote = other.AsRemote ();
			for (auto& it: GetECIESx25519SessionsListSync ())
				if (!memcmp (it->GetRemoteStaticKey (), remote->key, 32)) return it;
			return nullptr;
		}

		static Msg Wrap (std::shared_ptr<i2p::garlic::GarlicRoutingSession> session, const std::string& text)
		{
			auto msg = i2p::NewI2NPMessage (text.size ());
			memcpy (msg->GetPayload (), text.data (), text.size ());
			msg->len += text.size ();
			msg->FillI2NPMessageHeader (i2p::eI2NPData, 1);
			// once in 2^25 times no key with an Elligator representation is found and no message is made
			auto garlic = session->WrapSingleMessage (msg);
			return garlic ? garlic : session->WrapSingleMessage (msg);
		}

		Msg Send (const Peer& to, const std::string& text) { return Wrap (GetRoutingSession (to.AsRemote (), true), text); }

		// returns true if a message has been delivered
		bool Receive (Msg msg)
		{
			CHECK (msg); // the sender could not make it
			auto num = received.size ();
			auto copy = i2p::NewI2NPMessage (msg->GetLength ()); // the handler decrypts in place
			*copy = *msg;
			HandleGarlicMessage (copy);
			return received.size () > num;
		}

		// a new session is accepted once per 200 milliseconds
		bool ReceiveNewSession (Msg msg)
		{
			i2p::util::AdjustTimeOffset (1);
			return Receive (msg);
		}

		// what an I2CP destination does a second after a message that asked for a response: sends a
		// message without data if none has gone meanwhile
		std::vector<Msg> Respond ()
		{
			std::vector<Msg> msgs;
			std::list<std::pair<uint64_t, Session> > sessions;
			sessions.swap (waiting);
			for (auto& it: sessions)
				if (!it.second->IsTerminated () && it.second->IsResponseRequired ())
					if (auto msg = it.second->WrapSingleMessage (nullptr)) msgs.push_back (msg);
			return msgs;
		}

		void ScheduleSessionResponseTimer (Session session) override
		{
			waiting.push_back ({ i2p::util::GetSecondsSinceEpoch (), session });
		}

		void CleanupExpiredTags ()
		{
			// the timers whose second is over do not keep their sessions any more
			auto ts = i2p::util::GetSecondsSinceEpoch ();
			waiting.remove_if ([ts](const auto& it) { return ts > it.first + 2; });
			ClientDestination::CleanupExpiredTags ();
		}

		std::list<std::pair<uint64_t, Session> > waiting; // for Respond
		std::vector<std::string> received;
		i2p::garlic::ECIESX25519AEADRatchetSession * receivedFrom = nullptr; // session of the last one

		std::shared_ptr<const i2p::data::LocalLeaseSet> GetLeaseSet () override { return nullptr; }

	protected:

		bool HandleCloveI2NPMessage (i2p::I2NPMessageType typeID, const uint8_t * payload, size_t len, uint32_t,
			i2p::garlic::ECIESX25519AEADRatchetSession * from) override
		{
			if (typeID != i2p::eI2NPData) return false;
			received.push_back (std::string ((const char *)payload, len));
			receivedFrom = from;
			// a New Session has the LeaseSet of its sender with it
			auto it = Destinations ().find (from->GetRemoteStaticKey ());
			if (it != Destinations ().end ()) from->SetDestination (it->second);
			return true;
		}

	private:

		static std::map<i2p::data::Tag<32>, i2p::data::IdentHash>& Destinations () // by static key
		{
			static std::map<i2p::data::Tag<32>, i2p::data::IdentHash> destinations;
			return destinations;
		}

		i2p::data::CryptoKeyType m_Type;
};

inline bool IsEstablished (Session session) { return session && session->IsEstablished (); }

// what is seen on the way: the garlic message without its length
inline Bytes Wire (Msg msg)
{
	auto buf = msg->GetPayload ();
	return Bytes (buf + 4, buf + 4 + bufbe32toh (buf));
}

inline std::vector<i2p::data::CryptoKeyType> KeyTypes ()
{
	return {
		i2p::data::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD,
#if OPENSSL_PQ
		i2p::data::CRYPTO_KEY_TYPE_ECIES_MLKEM512_X25519_AEAD,
		i2p::data::CRYPTO_KEY_TYPE_ECIES_MLKEM768_X25519_AEAD,
		i2p::data::CRYPTO_KEY_TYPE_ECIES_MLKEM1024_X25519_AEAD
#endif
	};
}

#endif
