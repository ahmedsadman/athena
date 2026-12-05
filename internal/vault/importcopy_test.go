package vault

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	"athena/internal/validate"
)

func TestDiffImportClassification(t *testing.T) {
	v, _, _ := newTestVault(t)
	p := mustProject(t, v, "p", "dev")
	e := mustEnv(t, v, p, "dev")
	mustPut(t, v, e.ID, "A", "1")
	mustPut(t, v, e.ID, "B", "2")
	mustPut(t, v, e.ID, "C", "3")
	got, err := v.DiffImport(ctx, e.ID, map[string]string{"A": "1", "B": "9", "D": "4"})
	if err != nil {
		t.Fatal(err)
	}
	want := []ImportChange{{"D", ImportNew}, {"B", ImportChanged}, {"A", ImportUnchanged}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	mustPut(t, v, e.ID, "M", "a\nb")
	got, err = v.DiffImport(ctx, e.ID, map[string]string{"M": "a\r\nb"})
	if err != nil || len(got) != 1 || got[0].Status != ImportUnchanged {
		t.Fatalf("crlf: %v %v", got, err)
	}
}

func TestApplyImportLeavesOthersAlone(t *testing.T) {
	v, _, _ := newTestVault(t)
	p := mustProject(t, v, "p", "dev")
	e := mustEnv(t, v, p, "dev")
	mustPut(t, v, e.ID, "B", "2")
	mustPut(t, v, e.ID, "C", "3")
	created, updated, err := v.ApplyImport(ctx, e.ID, map[string]string{"Z": "1", "A": "1", "B": "9"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(created, []string{"A", "Z"}) || !reflect.DeepEqual(updated, []string{"B"}) {
		t.Fatalf("created %v updated %v", created, updated)
	}
	all, _ := v.GetAll(ctx, e.ID)
	if all["C"] != "3" || all["B"] != "9" || all["A"] != "1" || len(all) != 4 {
		t.Fatalf("%v", all)
	}
}

func TestApplyImportAtomic(t *testing.T) {
	v, _, _ := newTestVault(t)
	p := mustProject(t, v, "p", "dev")
	e := mustEnv(t, v, p, "dev")
	if _, _, err := v.ApplyImport(ctx, e.ID, map[string]string{"GOOD": "1", "bad key": "2"}); err == nil {
		t.Fatal("want error")
	}
	if l, _ := v.ListSecrets(ctx, e.ID); len(l) != 0 {
		t.Fatalf("written: %v", l)
	}
}

func TestCopyEnvironment(t *testing.T) {
	v, st, _ := newTestVault(t)
	p := mustProject(t, v, "p", "dev", "stg")
	src, dst := mustEnv(t, v, p, "dev"), mustEnv(t, v, p, "stg")
	mustPut(t, v, src.ID, "A", "1")
	mustPut(t, v, src.ID, "B", "two")
	n, err := v.CopyEnvironment(ctx, src.ID, dst.ID)
	if err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
	got, _ := v.GetAll(ctx, dst.ID)
	if got["A"] != "1" || got["B"] != "two" {
		t.Fatalf("%v", got)
	}
	var a, b []byte
	mustScan(t, st.DB.QueryRow(`SELECT value_ct FROM secrets WHERE environment_id=? AND key='A'`, src.ID), &a)
	mustScan(t, st.DB.QueryRow(`SELECT value_ct FROM secrets WHERE environment_id=? AND key='A'`, dst.ID), &b)
	if bytes.Equal(a, b) {
		t.Fatal("ciphertext identical")
	}
}

func TestCopyIntoNonEmptyFails(t *testing.T) {
	v, _, _ := newTestVault(t)
	p := mustProject(t, v, "p", "dev", "stg")
	src, dst := mustEnv(t, v, p, "dev"), mustEnv(t, v, p, "stg")
	mustPut(t, v, src.ID, "A", "1")
	mustPut(t, v, dst.ID, "X", "1")
	if _, err := v.CopyEnvironment(ctx, src.ID, dst.ID); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("got %v", err)
	}
}

func TestApplyImportReportsFirstInvalidKey(t *testing.T) {
	v, _, _ := newTestVault(t)
	p := mustProject(t, v, "p", "dev")
	e := mustEnv(t, v, p, "dev")
	_, _, err := v.ApplyImport(ctx, e.ID, map[string]string{"zeta bad": "s3cret", "alpha bad": "s3cret", "OK": "1"})
	if err == nil || !strings.Contains(err.Error(), "alpha bad") || strings.Contains(err.Error(), "zeta bad") || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("got %v", err)
	}
	var ve *validate.Error
	if !errors.As(err, &ve) {
		t.Fatalf("not a validate.Error: %v", err)
	}
}
