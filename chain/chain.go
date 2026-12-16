// Package chain builds, signs and broadcasts one unordered gameplay transaction.
//
// It mirrors the TypeScript SDK's performActionSync (poker-vm#2619) and
// pokerchain's cmd/perform-action: SIGN_MODE_DIRECT, gas limit 250,000, no fee, and an UNORDERED
// transaction (no account sequence; the chain de-duplicates on signer + timeout_timestamp).
// It talks to the node over gRPC with raw bytes, so it needs no generated chain types.
package chain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/status"

	"github.com/block52/pokerchain-go-client/keys"
	"github.com/block52/pokerchain-go-client/wire"
)

const (
	gasLimit   = 250_000
	timeoutTTL = 120 * time.Second // how far ahead timeout_timestamp is set; must be within the chain's max unordered TTL (10 minutes)
	// timeoutJitter spreads the timeout over a further second, in nanoseconds. See Timeout.
	timeoutJitter = time.Second
	// maxTimeoutRetries is how many times Broadcast retries after the chain reports a timeout collision.
	maxTimeoutRetries = 2
)

// Build returns the signed TxRaw bytes for one message. Pure: no network, so it is testable against golden vectors.
func Build(priv *secp256k1.PrivateKey, chainID string, accountNumber uint64, msgAny []byte, timeout time.Time) []byte {
	body := wire.TxBody(msgAny, timeout)
	authInfo := wire.AuthInfo(priv.PubKey().SerializeCompressed(), gasLimit)
	signature := keys.Sign64(priv, wire.SignDoc(body, authInfo, chainID, accountNumber))
	return wire.TxRaw(body, authInfo, signature)
}

// TxHash is the chain's hash of a transaction: SHA-256 of its bytes, upper-case hex.
func TxHash(tx []byte) string {
	sum := sha256.Sum256(tx)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// Node is the part of the chain client the service needs; tests replace it.
type Node interface {
	// AccountNumber is the account's number on the chain. It is assigned once, when the account is first seen, and never changes.
	AccountNumber(ctx context.Context, address string) (uint64, error)
	// Broadcast signs msgAny as priv's account (whose number is accountNumber) and returns the transaction hash.
	Broadcast(ctx context.Context, priv *secp256k1.PrivateKey, address string, accountNumber uint64, msgAny []byte) (string, error)
	// BroadcastAt signs msgAny with the given timeout and sends it once. The same message, account and timeout always
	// make the same bytes (signing is deterministic), so sending it again cannot make a second transaction: the chain
	// refuses the copy, reported as ErrAlreadySubmitted. The hash is returned whatever the outcome, so the caller can
	// look the transaction up when the outcome is unknown.
	BroadcastAt(ctx context.Context, priv *secp256k1.PrivateKey, address string, accountNumber uint64, msgAny []byte, timeout time.Time) (string, error)
	// HashAt is the hash BroadcastAt would send under, without sending anything.
	HashAt(priv *secp256k1.PrivateKey, accountNumber uint64, msgAny []byte, timeout time.Time) string
}

// ErrNoAccount means the address has no account on the chain yet: nothing has been sent to it.
var ErrNoAccount = errors.New("the address has no account on the chain yet (fund it first)")

// ErrAlreadySubmitted means the node refused a transaction because these exact bytes were sent before: it is in the
// mempool, or its unordered nonce (account and timeout) has been used. Whether that earlier copy executed successfully
// is a question for the transaction's result, looked up by hash.
var ErrAlreadySubmitted = errors.New("this transaction was already submitted")

// isDuplicate reports a CheckTx refusal of a copy: CometBFT's mempool cache (cosmos-sdk ErrTxInMempoolCache, code 19)
// or the unordered nonce already used by the same account and timeout.
func isDuplicate(code uint32, log string) bool {
	return code == 19 || strings.Contains(log, "has already used timeout")
}

// ErrRejected means the chain accepted the request but refused the transaction (CheckTx failed).
type ErrRejected struct {
	Code   uint32
	Log    string
	TxHash string
}

func (e *ErrRejected) Error() string {
	return fmt.Sprintf("chain rejected the transaction (code %d): %s", e.Code, e.Log)
}

// Client is the gRPC node client. Safe for concurrent use; a warm function container reuses it.
type Client struct {
	target  string
	chainID string
	useTLS  bool
	now     func() time.Time

	mu      sync.Mutex
	conn    *grpc.ClientConn
	accNums map[string]uint64 // a per-container cache; the durable copy is the signer_accounts row
}

// New does not connect; the connection is made on first use.
func New(target, chainID string, useTLS bool) *Client {
	return &Client{target: target, chainID: chainID, useTLS: useTLS, now: time.Now, accNums: map[string]uint64{}}
}

// Timeout returns the timeout_timestamp for a new unordered transaction.
//
// The chain's unordered "nonce" is the exact timeout, in nanoseconds, per signer: a second transaction from the
// same account with the same timeout is refused ("sender ... has already used timeout ..."). The TypeScript SDK
// only has millisecond clocks, so it keeps a per-process counter. That cannot work here: a function runs in
// many containers at once, and two of them serving the same player in the same millisecond would both pick the
// same value. So the timeout is the TTL plus a random offset of up to a second, in nanoseconds: no shared
// state (no Redis, no database row), and two transactions collide with probability about 1 in 10^9.
func Timeout(now time.Time) time.Time {
	return now.Add(timeoutTTL + time.Duration(rand.Int64N(int64(timeoutJitter))))
}

func (c *Client) connect() (*grpc.ClientConn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn, nil
	}
	creds := insecure.NewCredentials()
	if c.useTLS {
		creds = credentials.NewTLS(nil)
	}
	conn, err := grpc.NewClient(c.target, grpc.WithTransportCredentials(creds), grpc.WithDefaultCallOptions(grpc.ForceCodecV2(rawCodec{})))
	if err != nil {
		return nil, err
	}
	c.conn = conn
	return conn, nil
}

// AccountNumber implements Node. It caches in memory; the signer also keeps the number in the account's row.
func (c *Client) AccountNumber(ctx context.Context, address string) (uint64, error) {
	c.mu.Lock()
	n, ok := c.accNums[address]
	c.mu.Unlock()
	if ok {
		return n, nil
	}
	conn, err := c.connect()
	if err != nil {
		return 0, err
	}
	var res []byte
	if err := conn.Invoke(ctx, "/cosmos.auth.v1beta1.Query/AccountInfo", wire.AccountInfoRequest(address), &res); err != nil {
		if status.Code(err) == codes.NotFound {
			return 0, ErrNoAccount
		}
		return 0, fmt.Errorf("account number: %w", err)
	}
	n, err = wire.DecodeAccountNumber(res)
	if err != nil {
		return 0, fmt.Errorf("account number: %w", err)
	}
	c.mu.Lock()
	c.accNums[address] = n
	c.mu.Unlock()
	return n, nil
}

// Broadcast implements Node.
func (c *Client) Broadcast(ctx context.Context, priv *secp256k1.PrivateKey, _ string, accountNumber uint64, msgAny []byte) (string, error) {
	conn, err := c.connect()
	if err != nil {
		return "", err
	}
	// A random timeout collides with another of this player's transactions with probability about 1 in 10^9, and the
	// chain refuses that cleanly at CheckTx. Try again with a fresh timeout instead of failing the player's action.
	for attempt := 0; ; attempt++ {
		tx := Build(priv, c.chainID, accountNumber, msgAny, Timeout(c.now()))
		var res []byte
		if err := conn.Invoke(ctx, "/cosmos.tx.v1beta1.Service/BroadcastTx", wire.BroadcastTxRequest(tx), &res); err != nil {
			return "", fmt.Errorf("broadcast: %w", err)
		}
		out, err := wire.DecodeBroadcastTxResponse(res)
		if err != nil {
			return "", fmt.Errorf("broadcast: %w", err)
		}
		if out.Code == 0 {
			return out.TxHash, nil
		}
		if attempt < maxTimeoutRetries && strings.Contains(out.RawLog, "has already used timeout") {
			continue
		}
		return out.TxHash, &ErrRejected{Code: out.Code, Log: out.RawLog, TxHash: out.TxHash}
	}
}

// BroadcastAt implements Node. Unlike Broadcast it never retries with a fresh timeout: a new timeout is a new
// transaction, so a message that must take effect at most once (one that moves money) would take effect twice.
func (c *Client) BroadcastAt(ctx context.Context, priv *secp256k1.PrivateKey, _ string, accountNumber uint64, msgAny []byte, timeout time.Time) (string, error) {
	tx := Build(priv, c.chainID, accountNumber, msgAny, timeout)
	hash := TxHash(tx)
	conn, err := c.connect()
	if err != nil {
		return hash, err
	}
	var res []byte
	if err := conn.Invoke(ctx, "/cosmos.tx.v1beta1.Service/BroadcastTx", wire.BroadcastTxRequest(tx), &res); err != nil {
		return hash, fmt.Errorf("broadcast: %w", err)
	}
	out, err := wire.DecodeBroadcastTxResponse(res)
	if err != nil {
		return hash, fmt.Errorf("broadcast: %w", err)
	}
	switch {
	case out.Code == 0:
		return hash, nil
	case isDuplicate(out.Code, out.RawLog):
		return hash, ErrAlreadySubmitted
	default:
		return hash, &ErrRejected{Code: out.Code, Log: out.RawLog, TxHash: hash}
	}
}

// HashAt implements Node.
func (c *Client) HashAt(priv *secp256k1.PrivateKey, accountNumber uint64, msgAny []byte, timeout time.Time) string {
	return TxHash(Build(priv, c.chainID, accountNumber, msgAny, timeout))
}

// IsRejected reports whether err is a chain refusal.
func IsRejected(err error) bool { var r *ErrRejected; return errors.As(err, &r) }

// rawCodec passes already-encoded protobuf bytes through gRPC unchanged.
type rawCodec struct{}

func (rawCodec) Name() string { return "proto" }

func (rawCodec) Marshal(v any) (mem.BufferSlice, error) {
	b, ok := v.([]byte)
	if !ok {
		return nil, fmt.Errorf("rawCodec: want []byte, got %T", v)
	}
	return mem.BufferSlice{mem.SliceBuffer(b)}, nil
}

func (rawCodec) Unmarshal(data mem.BufferSlice, v any) error {
	p, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("rawCodec: want *[]byte, got %T", v)
	}
	*p = data.Materialize()
	return nil
}

var _ encoding.CodecV2 = rawCodec{}
