package enclave

import (
	"encoding/json/v2"
	"errors"
	"log"
	"net/http"

	"github.com/hylswind/tender-enclave/pkg/protocol"
)

// MaxBodySize leaves room for the largest valid call, an award of
// protocol.MaxAwardBatch tenders whose messages have the maximum length.
const MaxBodySize = 32 << 20

// Handler serves POST /invoke, the only endpoint.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /invoke", func(w http.ResponseWriter, r *http.Request) {
		var req protocol.InvokeRequest
		err := json.UnmarshalRead(http.MaxBytesReader(w, r.Body, MaxBodySize), &req, json.RejectUnknownMembers(true))
		if err != nil || req.Op == "" || req.Sealed == nil || req.Records == nil {
			reply(w, http.StatusBadRequest, protocol.ErrorReply{Error: protocol.ErrBadRequest})
			return
		}
		out, err := s.Invoke(r.Context(), &req)
		switch {
		case errors.Is(err, errSealedCall):
			reply(w, http.StatusBadRequest, protocol.ErrorReply{Error: protocol.ErrBadSealedCall})
		case err != nil:
			log.Print("cannot seal a response")
			w.WriteHeader(http.StatusInternalServerError)
		default:
			reply(w, http.StatusOK, out)
		}
	})
	return mux
}

func reply(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		log.Print("cannot encode a reply")
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(b)
}
