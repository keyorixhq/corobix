package zzrepro

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/internal/pgmock"
	"github.com/jackc/pgx/v5/pgproto3"
)

func TestZZValuesMismatch(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer ln.Close()
	steps := []pgmock.Step{
		pgmock.ExpectAnyMessage(&pgproto3.StartupMessage{ProtocolVersion: pgproto3.ProtocolVersion30, Parameters: map[string]string{}}),
		pgmock.SendMessage(&pgproto3.AuthenticationOk{}),
		pgmock.SendMessage(&pgproto3.ParameterStatus{Name: "standard_conforming_strings", Value: "on"}),
		pgmock.SendMessage(&pgproto3.ParameterStatus{Name: "client_encoding", Value: "UTF8"}),
		pgmock.SendMessage(&pgproto3.BackendKeyData{ProcessID: 0, SecretKey: []byte{0, 0, 0, 0}}),
		pgmock.SendMessage(&pgproto3.ReadyForQuery{TxStatus: 'I'}),
	}
	steps = append(steps,
		pgmock.ExpectAnyMessage(&pgproto3.Query{}),
		pgmock.SendMessage(&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{
			{Name: []byte("a"), DataTypeOID: 25}, {Name: []byte("b"), DataTypeOID: 25}, {Name: []byte("c"), DataTypeOID: 25},
		}}),
		pgmock.SendMessage(&pgproto3.DataRow{Values: [][]byte{[]byte("x")}}),
		pgmock.SendMessage(&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")}),
		pgmock.SendMessage(&pgproto3.ReadyForQuery{TxStatus: 'I'}),
	)
	script := &pgmock.Script{Steps: steps}
	go func() {
		c, err := ln.Accept()
		if err != nil { return }
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		script.Run(pgproto3.NewBackend(c, c))
	}()
	cfg, err := pgx.ParseConfig("postgres://u@" + ln.Addr().String() + "/d?sslmode=disable")
	if err != nil { t.Fatal(err) }
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil { t.Fatal(err) }
	rows, err := conn.Query(ctx, "select 1")
	if err != nil { t.Fatal(err) }
	if !rows.Next() { t.Fatalf("no row, err=%v", rows.Err()) }
	func() {
		defer func() {
			if r := recover(); r != nil { t.Logf("PANIC rows.Values(): %v", r) } else { t.Logf("ok rows.Values(): no panic") }
		}()
		v, err := rows.Values()
		t.Logf("  values=%v err=%v", v, err)
	}()
}
