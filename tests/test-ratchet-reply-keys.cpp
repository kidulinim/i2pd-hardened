// i2pd-hardened: every New Session Reply has its own ephemeral key (ECIES specification, 1g).
// Before, all replies after the first were encrypted with the first one's key and nonce, and
// with ML-KEM keys nobody could read them. Bob answers a New Session with several replies
// before he hears from Alice, for X25519 and, if OpenSSL has them, all ML-KEM key types.
//  K1 different ephemeral keys, no common keystream
//  K2 Alice reads all replies, in any order
//  K3 the session gets the keys of the reply that reached Alice first, both directions work,
//     the other replies can still be read
//  K4 the tags of the other replies are deleted
//  K5 one reply's worth of tags with a large inbound tags setting, not one per reply
//  K6 nothing is left of sessions that Alice never confirms, however long Bob goes on sending
#include "ratchet-peers.h"

static const int NUM_REPLIES = 6;

struct Talk
{
	std::shared_ptr<Peer> alice, bob;
	std::vector<std::string> texts;
	std::vector<Msg> replies;

	Talk (boost::asio::io_context& service, i2p::data::CryptoKeyType type, int numReplies, int numTags = 0):
		alice (Peer::Create (service, type, numTags)), bob (Peer::Create (service, type, numTags))
	{
		CHECK (bob->ReceiveNewSession (alice->Send (*bob, "request")));
		for (int i = 0; i < numReplies; i++)
		{
			texts.push_back (std::string (300, 'a' + i));
			replies.push_back (bob->Send (*alice, texts.back ()));
			CHECK (replies.back ());
		}
	}
};

static void Test (boost::asio::io_context& service, i2p::data::CryptoKeyType type)
{
	std::cout << "Key type " << type << std::endl;
	size_t payloadOffset = 8 + 32 + 16; // tag, ephemeral key, MAC of the key section
#if OPENSSL_PQ
	if (type > i2p::data::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD)
		payloadOffset += i2p::crypto::GetMLKEMCipherTextLen (type) + 16;
#endif
	{
		Talk t (service, type, NUM_REPLIES);
		for (int i = 0; i < NUM_REPLIES; i++)
			for (int j = 0; j < i; j++)
			{
				auto a = Wire (t.replies[i]), b = Wire (t.replies[j]);
				CHECK (memcmp (a.data () + 8, b.data () + 8, 32)); // ephemeral keys
				// the text is at the same place in all replies: datetime (7), clove header (3), flag (1),
				// destination (32), type, msgID and expiration (9)
				size_t offset = payloadOffset + 7 + 3 + 1 + 32 + 9, same = 0;
				CHECK (a.size () > offset + 300 && b.size () > offset + 300);
				for (size_t k = 0; k < 300; k++)
					if ((a[offset + k] ^ b[offset + k]) == (uint8_t)(t.texts[i][k] ^ t.texts[j][k])) same++;
				CHECK (same < 30); // about one by chance, 300 with a common keystream
			}
		std::cout << "K1 " << NUM_REPLIES << " replies: different keys, no common keystream" << std::endl;
		for (int i = NUM_REPLIES - 1; i >= 0; i--)
			CHECK (t.alice->Receive (t.replies[i]) && t.alice->received.back () == t.texts[i]);
		Talk t1 (service, type, NUM_REPLIES);
		for (int i = 0; i < NUM_REPLIES; i++)
			CHECK (t1.alice->Receive (t1.replies[i]) && t1.alice->received.back () == t1.texts[i]);
		std::cout << "K2 Alice reads all replies in both orders" << std::endl;
	}
	size_t numTags = 0; // with one reply
	for (int first = -1; first < NUM_REPLIES; first++)
	{
		Talk t (service, type, first < 0 ? 1 : NUM_REPLIES);
		CHECK (t.alice->Receive (t.replies[first < 0 ? 0 : first]));
		CHECK (!IsEstablished (t.bob->With (*t.alice)));
		CHECK (t.bob->Receive (t.alice->Send (*t.bob, "first message")) && t.bob->received.back () == "first message");
		CHECK (IsEstablished (t.bob->With (*t.alice)));
		for (int i = 0; i < 5; i++)
		{
			auto toAlice = t.bob->Send (*t.alice, "to Alice"), toBob = t.alice->Send (*t.bob, "to Bob");
			CHECK (t.alice->Receive (toAlice) && t.alice->received.back () == "to Alice");
			CHECK (t.bob->Receive (toBob) && t.bob->received.back () == "to Bob");
		}
		if (first >= 0)
			for (int i = 0; i < NUM_REPLIES; i++)
				if (i != first) CHECK (t.alice->Receive (t.replies[i]) && t.alice->received.back () == t.texts[i]);
		t.bob->CleanupExpiredTags ();
		if (first < 0)
			numTags = t.bob->GetNumIncomingECIESx25519Tags ();
		else
			CHECK (t.bob->GetNumIncomingECIESx25519Tags () == numTags);
	}
	std::cout << "K3 the session has the keys of the reply Alice got first" << std::endl;
	std::cout << "K4 the tags of the other replies are deleted, " << numTags << " left" << std::endl;
	{
		Talk one (service, type, 1, 800), t (service, type, NUM_REPLIES, 800);
		auto numOne = one.bob->GetNumIncomingECIESx25519Tags (), num = t.bob->GetNumIncomingECIESx25519Tags ();
		CHECK (numOne == 800 && num == numOne + (NUM_REPLIES - 1)*i2p::garlic::ECIESX25519_MIN_NUM_GENERATED_TAGS);
		// Alice takes a later reply: the session gets all tags with her first message
		CHECK (t.alice->Receive (t.replies[2]) && t.bob->Receive (t.alice->Send (*t.bob, "first message")));
		t.bob->CleanupExpiredTags ();
		CHECK (t.bob->GetNumIncomingECIESx25519Tags () >= 800);
		std::cout << "K5 800 inbound tags: " << num << " for " << NUM_REPLIES << " replies" << std::endl;
	}
	{
		Talk t (service, type, NUM_REPLIES);
		std::weak_ptr<i2p::garlic::ECIESX25519AEADRatchetSession> session = t.bob->With (*t.alice);
		size_t most = 0;
		for (int i = 0; i < 600; i++)
		{
			if (i < 300) CHECK (t.bob->Send (*t.alice, "one more")); // she gets none of them
			i2p::util::AdjustTimeOffset (1);
			if (!(i % 10)) t.bob->CleanupExpiredTags ();
			most = std::max (most, t.bob->GetNumIncomingECIESx25519Tags ());
			// nothing goes over it after 15 s, and it is received over for 180 s more
			CHECK (i < 230 || session.expired ());
		}
		CHECK (!t.bob->With (*t.alice) && !t.bob->GetNumIncomingECIESx25519Tags ());
		std::cout << "K6 sessions never confirmed are gone with their tags, " << most << " at most" << std::endl;
	}
}

int main ()
{
	i2p::crypto::InitCrypto (false);
	boost::asio::io_context service;
	for (auto type: KeyTypes ())
		Test (service, type);
	std::cout << "test-ratchet-reply-keys: all checks passed" << std::endl;
	return 0;
}
