package grpcpq

import (
	"context"
	"fmt"
	"io"
	"log"
	"time"

	greeterv1 "github.com/andrew-ships-stuff/go-post-quantum/gen/greeter/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// GreeterServer is a reference Greeter implementation shared by the CLI
// (`gopq grpc serve`), the examples, and the Docker compose stack. It fills
// each reply with the PQInfo recorded by the PQ interceptors, so clients can
// observe the post-quantum key exchange that carried their RPC.
type GreeterServer struct {
	greeterv1.UnimplementedGreeterServer
	Logger *log.Logger
	// StreamCount is how many greetings StreamGreetings emits (default 5).
	StreamCount int
}

// NewGreeterServer builds the reference Greeter service.
func NewGreeterServer(logger *log.Logger) *GreeterServer {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &GreeterServer{Logger: logger, StreamCount: 5}
}

// RegisterGreeter registers the reference Greeter service with a gRPC server.
func RegisterGreeter(s *grpc.Server, impl *GreeterServer) {
	greeterv1.RegisterGreeterServer(s, impl)
}

// SayHello implements greeter.v1.Greeter/SayHello.
func (s *GreeterServer) SayHello(ctx context.Context, req *greeterv1.HelloRequest) (*greeterv1.HelloReply, error) {
	name := req.GetName()
	if name == "" {
		name = "quantum traveler"
	}
	reply := &greeterv1.HelloReply{
		Message: fmt.Sprintf("Hello, %s! This greeting crossed a post-quantum secured channel.", name),
	}
	if info, ok := PQInfoFromContext(ctx); ok {
		reply.Pq = pqInfoToProto(info)
		s.Logger.Printf("grpcpq: SayHello served over %s", info)
	}
	return reply, nil
}

// StreamGreetings implements greeter.v1.Greeter/StreamGreetings.
func (s *GreeterServer) StreamGreetings(req *greeterv1.HelloRequest, stream greeterv1.Greeter_StreamGreetingsServer) error {
	name := req.GetName()
	if name == "" {
		name = "quantum traveler"
	}
	count := s.StreamCount
	if count <= 0 {
		count = 5
	}
	var pq *greeterv1.PQInfo
	if info, ok := PQInfoFromContext(stream.Context()); ok {
		pq = pqInfoToProto(info)
		s.Logger.Printf("grpcpq: StreamGreetings started over %s", info)
	}
	for i := 1; i <= count; i++ {
		if err := stream.Send(&greeterv1.HelloReply{
			Message: fmt.Sprintf("Greeting %d/%d for %s — still quantum-safe.", i, count, name),
			Pq:      pq,
		}); err != nil {
			return status.Errorf(codes.Internal, "send: %v", err)
		}
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return nil
}

// pqInfoToProto converts the library PQInfo into the protobuf message.
func pqInfoToProto(info PQInfo) *greeterv1.PQInfo {
	return &greeterv1.PQInfo{
		Group:       info.Group,
		GroupId:     info.GroupID,
		CipherSuite: info.CipherSuite,
		TlsVersion:  info.TLSVersion,
		PostQuantum: info.PostQuantum,
	}
}
