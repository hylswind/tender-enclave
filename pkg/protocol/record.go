package protocol

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json/v2"
	"errors"
)

// Record types.
const (
	TypeRequest = "request"
	TypeTender  = "tender"
	TypeAward   = "award"
)

// Record is a stored record as it travels in JSON. Type is present in /invoke
// bodies only and is an unsigned hint: readers must rely on the type inside
// PublicBytes. Which sealed parts are present depends on the endpoint.
type Record struct {
	Type            string `json:"type,omitzero"`
	PublicBytes     Bytes  `json:"public_bytes"`
	EnclaveSig      Bytes  `json:"enclave_sig"`
	SealedOwner     Bytes  `json:"sealed_owner,omitzero"`
	SealedForBuyer  Bytes  `json:"sealed_for_buyer,omitzero"`
	SealedForSeller Bytes  `json:"sealed_for_seller,omitzero"`
	SealedContact   Bytes  `json:"sealed_contact,omitzero"`
}

// Public parts. All times are Unix seconds.
type (
	RequestPublic struct {
		Type            string   `json:"type"`
		RequestID       string   `json:"request_id"`
		Title           string   `json:"title"`
		Description     string   `json:"description"`
		Tags            []string `json:"tags"`
		CreatedAt       int64    `json:"created_at"`
		ExpiresAt       int64    `json:"expires_at"`
		SealedOwnerHash Bytes    `json:"sealed_owner_hash"`
	}
	TenderPublic struct {
		Type                string `json:"type"`
		TenderID            string `json:"tender_id"`
		RequestID           string `json:"request_id"`
		SellerEmail         string `json:"seller_email"`
		SellerKEMPublicKey  Bytes  `json:"seller_kem_public_key"`
		CreatedAt           int64  `json:"created_at"`
		SealedForBuyerHash  Bytes  `json:"sealed_for_buyer_hash"`
		SealedForSellerHash Bytes  `json:"sealed_for_seller_hash"`
	}
	AwardPublic struct {
		Type              string `json:"type"`
		TenderID          string `json:"tender_id"`
		RequestID         string `json:"request_id"`
		AwardedAt         int64  `json:"awarded_at"`
		SealedContactHash Bytes  `json:"sealed_contact_hash"`
	}
)

// TenderContent is the plaintext of sealed_for_buyer and sealed_for_seller.
type TenderContent struct {
	TenderID    string `json:"tender_id"`
	RequestID   string `json:"request_id"`
	SellerEmail string `json:"seller_email"`
	Price       string `json:"price"`
	Currency    string `json:"currency"`
	Message     string `json:"message"`
}

// Owner is the plaintext of sealed_owner.
type Owner struct {
	Email            string
	KEMPublicKey     Bytes
	SigningPublicKey Bytes
}

func signRecord(enclave *mldsa.PrivateKey, public any) (pub, sig Bytes, err error) {
	if pub, err = json.Marshal(public); err != nil {
		return nil, nil, err
	}
	sig, err = sign(enclave, ctxRecord, pub)
	return pub, sig, err
}

// NewRequestRecord seals the owner and signs a request record. It fills in
// Type and SealedOwnerHash of p.
func NewRequestRecord(enclave *mldsa.PrivateKey, storageKey []byte, p RequestPublic, owner Owner) (*Record, error) {
	email, err := EncodeEmail(owner.Email)
	if err != nil {
		return nil, err
	}
	if len(owner.KEMPublicKey) != KEMPublicKeySize || len(owner.SigningPublicKey) != SigningPublicKeySize {
		return nil, errors.New("invalid owner key size")
	}
	pt := append(append(email, owner.KEMPublicKey...), owner.SigningPublicKey...)
	sealed, err := aesSeal(storageKey, pt, []byte(p.RequestID))
	if err != nil {
		return nil, err
	}
	p.Type, p.SealedOwnerHash = TypeRequest, Hash(sealed)
	pub, sig, err := signRecord(enclave, p)
	if err != nil {
		return nil, err
	}
	return &Record{Type: TypeRequest, PublicBytes: pub, EnclaveSig: sig, SealedOwner: sealed}, nil
}

// OpenOwner decrypts the sealed_owner of a verified request.
func OpenOwner(storageKey []byte, p *RequestPublic, sealedOwner []byte) (*Owner, error) {
	pt, err := aesOpen(storageKey, sealedOwner, []byte(p.RequestID))
	if err != nil {
		return nil, err
	}
	if len(pt) != emailSize+KEMPublicKeySize+SigningPublicKeySize {
		return nil, errors.New("invalid owner size")
	}
	email, err := DecodeEmail(pt[:emailSize])
	if err != nil {
		return nil, err
	}
	pt = pt[emailSize:]
	return &Owner{email, Bytes(pt[:KEMPublicKeySize:KEMPublicKeySize]), Bytes(pt[KEMPublicKeySize:])}, nil
}

// NewTenderRecord seals a tender to the buyer and to the seller and signs it.
func NewTenderRecord(enclave *mldsa.PrivateKey, buyerKEM, sellerKEM []byte, createdAt int64, c TenderContent) (*Record, error) {
	buyer, err := ParseKEMPublicKey(buyerKEM)
	if err != nil {
		return nil, err
	}
	seller, err := ParseKEMPublicKey(sellerKEM)
	if err != nil {
		return nil, err
	}
	pt, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	forBuyer, err := HPKESeal(buyer, InfoSealedForBuyer, pt)
	if err != nil {
		return nil, err
	}
	forSeller, err := HPKESeal(seller, InfoSealedForSeller, pt)
	if err != nil {
		return nil, err
	}
	pub, sig, err := signRecord(enclave, TenderPublic{
		Type: TypeTender, TenderID: c.TenderID, RequestID: c.RequestID, SellerEmail: c.SellerEmail,
		SellerKEMPublicKey: sellerKEM, CreatedAt: createdAt,
		SealedForBuyerHash: Hash(forBuyer), SealedForSellerHash: Hash(forSeller),
	})
	if err != nil {
		return nil, err
	}
	return &Record{Type: TypeTender, PublicBytes: pub, EnclaveSig: sig, SealedForBuyer: forBuyer, SealedForSeller: forSeller}, nil
}

// NewAwardRecord seals the buyer email to the tender's seller and signs the
// award.
func NewAwardRecord(enclave *mldsa.PrivateKey, tender *TenderPublic, buyerEmail string, awardedAt int64) (*Record, error) {
	seller, err := ParseKEMPublicKey(tender.SellerKEMPublicKey)
	if err != nil {
		return nil, err
	}
	pt, err := EncodeEmail(buyerEmail)
	if err != nil {
		return nil, err
	}
	sealed, err := HPKESeal(seller, InfoSealedContact, pt)
	if err != nil {
		return nil, err
	}
	pub, sig, err := signRecord(enclave, AwardPublic{
		Type: TypeAward, TenderID: tender.TenderID, RequestID: tender.RequestID,
		AwardedAt: awardedAt, SealedContactHash: Hash(sealed),
	})
	if err != nil {
		return nil, err
	}
	return &Record{Type: TypeAward, PublicBytes: pub, EnclaveSig: sig, SealedContact: sealed}, nil
}

func verifyRecord(enclave *mldsa.PublicKey, r *Record, public any) error {
	if err := verify(enclave, ctxRecord, r.PublicBytes, r.EnclaveSig); err != nil {
		return err
	}
	return unmarshalStrict(r.PublicBytes, public)
}

// checkSealed compares a sealed part with its signed hash. An absent part is
// accepted, because most readers do not receive every part.
func checkSealed(sealed, hash Bytes) error {
	if sealed != nil && !bytes.Equal(Hash(sealed), hash) {
		return errors.New("sealed part does not match its signed hash")
	}
	return nil
}

var errType = errors.New("unexpected record type")

// VerifyRequest checks the enclave signature, the type and the hash of every
// sealed part present. The caller must still compare the IDs with the ones it
// asked for.
func VerifyRequest(enclave *mldsa.PublicKey, r *Record) (*RequestPublic, error) {
	var p RequestPublic
	if err := verifyRecord(enclave, r, &p); err != nil {
		return nil, err
	}
	if p.Type != TypeRequest {
		return nil, errType
	}
	if err := checkSealed(r.SealedOwner, p.SealedOwnerHash); err != nil {
		return nil, err
	}
	return &p, nil
}

// VerifyTender is VerifyRequest for a tender.
func VerifyTender(enclave *mldsa.PublicKey, r *Record) (*TenderPublic, error) {
	var p TenderPublic
	if err := verifyRecord(enclave, r, &p); err != nil {
		return nil, err
	}
	if p.Type != TypeTender {
		return nil, errType
	}
	if err := errors.Join(checkSealed(r.SealedForBuyer, p.SealedForBuyerHash),
		checkSealed(r.SealedForSeller, p.SealedForSellerHash)); err != nil {
		return nil, err
	}
	return &p, nil
}

// VerifyAward is VerifyRequest for an award.
func VerifyAward(enclave *mldsa.PublicKey, r *Record) (*AwardPublic, error) {
	var p AwardPublic
	if err := verifyRecord(enclave, r, &p); err != nil {
		return nil, err
	}
	if p.Type != TypeAward {
		return nil, errType
	}
	if err := checkSealed(r.SealedContact, p.SealedContactHash); err != nil {
		return nil, err
	}
	return &p, nil
}
