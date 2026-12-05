package vault

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"athena/internal/crypto"
	"athena/internal/store"
)

func newKey(t *testing.T) *crypto.MasterKey {
	t.Helper()
	ks, err := crypto.ParseKeyringEnv(crypto.GenerateMasterKey())
	if err != nil {
		t.Fatal(err)
	}
	return ks[0]
}

type rotEnv struct {
	v    *Vault
	st   *store.Store
	ring *crypto.Keyring
	path string
	a    *crypto.MasterKey
	text string
}

func newRotEnv(t *testing.T) *rotEnv {
	t.Helper()
	textA := crypto.GenerateMasterKey()
	path := filepath.Join(t.TempDir(), "keys")
	if err := os.WriteFile(path, []byte(textA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ring, err := crypto.NewFileKeyring(path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "athena.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if _, err := store.EnsureActiveKey(ctx, st, ring); err != nil {
		t.Fatal(err)
	}
	return &rotEnv{v: New(st, ring), st: st, ring: ring, path: path, a: ring.Keys()[0], text: textA}
}

// appendKey adds a new key to the keyring file and reloads.
func (r *rotEnv) appendKey(t *testing.T) *crypto.MasterKey {
	t.Helper()
	text := crypto.GenerateMasterKey()
	f, err := os.OpenFile(r.path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(text + "\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := r.ring.Reload(); err != nil {
		t.Fatal(err)
	}
	ks := r.ring.Keys()
	return ks[len(ks)-1]
}

func (r *rotEnv) populate(t *testing.T) []Environment {
	t.Helper()
	var envs []Environment
	for _, pn := range []string{"p1", "p2"} {
		p := mustProject(t, r.v, pn, "dev", "prod")
		for _, en := range []string{"dev", "prod"} {
			e := mustEnv(t, r.v, p, en)
			for _, k := range []string{"K1", "K2", "K3"} {
				mustPut(t, r.v, e.ID, k, fmt.Sprintf("%s-%s-%s", pn, en, k))
			}
			envs = append(envs, e)
		}
	}
	return envs
}

func snapshot(t *testing.T, st *store.Store) (deks, vals map[string]string) {
	t.Helper()
	deks, vals = map[string]string{}, map[string]string{}
	rows, err := st.DB.Query(`SELECT id,dek_ct,dek_nonce FROM environments`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id int64
		var b, n []byte
		if err := rows.Scan(&id, &b, &n); err != nil {
			t.Fatal(err)
		}
		deks[fmt.Sprint(id)] = fmt.Sprintf("%x|%x", b, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	rows, err = st.DB.Query(`SELECT environment_id,key,value_ct,value_nonce FROM secrets`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id int64
		var k string
		var b, n []byte
		if err := rows.Scan(&id, &k, &b, &n); err != nil {
			t.Fatal(err)
		}
		vals[fmt.Sprint(id, k)] = fmt.Sprintf("%x|%x", b, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	if len(deks) == 0 || len(vals) == 0 {
		t.Fatal("empty snapshot")
	}
	return
}

func TestRotateReencryptsEverything(t *testing.T) {
	r := newRotEnv(t)
	envs := r.populate(t)
	ct, nonce, err := r.a.SealTOTP([]byte("totp-secret"))
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, r.st, `INSERT INTO admin(id,password_hash,password_changed_at,totp_enabled,totp_secret_ct,totp_secret_nonce) VALUES(1,'x',0,1,?,?)`, ct, nonce)
	d0, v0 := snapshot(t, r.st)
	b := r.appendKey(t)
	if err := r.v.Rotate(ctx, b.Fingerprint()); err != nil {
		t.Fatal(err)
	}
	for _, e := range envs {
		all, err := r.v.GetAll(ctx, e.ID)
		if err != nil || len(all) != 3 {
			t.Fatalf("%v %v", all, err)
		}
		pn, en, _ := r.v.EnvironmentPath(ctx, e.ID)
		for _, k := range []string{"K1", "K2", "K3"} {
			if want := fmt.Sprintf("%s-%s-%s", pn, en, k); all[k] != want {
				t.Fatalf("%s/%s %s: got %q want %q", pn, en, k, all[k], want)
			}
		}
	}
	fp, _, _ := store.GetMeta(ctx, r.st.DB, store.MetaActiveKey)
	if fp != b.Fingerprint() {
		t.Fatal("meta fp")
	}
	d1, v1 := snapshot(t, r.st)
	for k, x := range d0 {
		if d1[k] == x {
			t.Fatalf("dek %s unchanged", k)
		}
	}
	for k, x := range v0 {
		if v1[k] == x {
			t.Fatalf("value %s unchanged", k)
		}
	}
	var tct, tn []byte
	mustScan(t, r.st.DB.QueryRow(`SELECT totp_secret_ct,totp_secret_nonce FROM admin WHERE id=1`), &tct, &tn)
	pt, err := b.OpenTOTP(tct, tn)
	if err != nil || string(pt) != "totp-secret" {
		t.Fatalf("totp %q %v", pt, err)
	}

	// Ring with only B works.
	ringB, err := crypto.NewEnvKeyring(readLine(t, r.path, 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(r.st, ringB).GetSecret(ctx, envs[0].ID, "K1"); err != nil {
		t.Fatal(err)
	}
	// Ring with only A is told B is missing.
	ringA, _ := crypto.NewEnvKeyring(r.text)
	_, err = store.ActiveKey(ctx, r.st.DB, ringA)
	var miss *store.ActiveKeyMissingError
	if !errors.As(err, &miss) || miss.ShortID != b.ShortID() {
		t.Fatalf("got %v", err)
	}
}

func readLine(t *testing.T, path string, n int) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")[n]
}

func TestRotateFailureMidwayRollsBack(t *testing.T) {
	r := newRotEnv(t)
	envs := r.populate(t)
	d0, v0 := snapshot(t, r.st)
	b := r.appendKey(t)
	calls := 0
	boom := errors.New("boom")
	r.v.rotateHook = func(step string) error {
		calls++
		if calls == 2 {
			return boom
		}
		return nil
	}
	if err := r.v.Rotate(ctx, b.Fingerprint()); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
	fp, _, _ := store.GetMeta(ctx, r.st.DB, store.MetaActiveKey)
	if fp != r.a.Fingerprint() {
		t.Fatal("meta changed")
	}
	d1, v1 := snapshot(t, r.st)
	for k := range d0 {
		if d0[k] != d1[k] {
			t.Fatal("dek changed")
		}
	}
	for k := range v0 {
		if v0[k] != v1[k] {
			t.Fatal("value changed")
		}
	}
	ringA, _ := crypto.NewEnvKeyring(r.text)
	va := New(r.st, ringA)
	for _, e := range envs {
		if _, err := va.GetAll(ctx, e.ID); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRotateRefusesAmbiguous(t *testing.T) {
	r := newRotEnv(t)
	b := r.appendKey(t)
	r.appendKey(t)
	if err := r.v.Rotate(ctx, b.Fingerprint()); !errors.Is(err, ErrRotationAmbiguous) {
		t.Fatalf("got %v", err)
	}
}

func TestRotateRefusesActive(t *testing.T) {
	r := newRotEnv(t)
	r.appendKey(t)
	if err := r.v.Rotate(ctx, r.a.Fingerprint()); !errors.Is(err, ErrAlreadyActive) {
		t.Fatalf("got %v", err)
	}
	if err := r.v.Rotate(ctx, strings.Repeat("0", 64)); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("got %v", err)
	}
}

func TestKeyringStatus(t *testing.T) {
	r := newRotEnv(t)
	b := r.appendKey(t)
	s, err := r.v.KeyringStatus(ctx)
	if err != nil || s.Active.Fingerprint() != r.a.Fingerprint() || len(s.Unused) != 1 || s.Unused[0].Fingerprint() != b.Fingerprint() {
		t.Fatalf("%+v %v", s, err)
	}
}

func TestRotateDoesNotTouchTokens(t *testing.T) {
	r := newRotEnv(t)
	envs := r.populate(t)
	mustExec(t, r.st, `INSERT INTO tokens(name,display_prefix,token_hash,environment_id,env_label,allowed_cidrs,expires_at,created_at,last_used_at,last_used_ip,revoked_at) VALUES('t','ath_x','hash',?,'lbl','10.0.0.0/8',99,5,6,'1.2.3.4',7)`, envs[0].ID)
	mustExec(t, r.st, `INSERT INTO admin(id,password_hash,password_changed_at) VALUES(1,'pwhash',3)`)
	mustExec(t, r.st, `INSERT INTO sessions(id_hash,csrf_token,created_at,last_seen_at,expires_at,ip,user_agent) VALUES('s','c',1,2,3,'ip','ua')`)
	dump := func(q string) string {
		rows, err := r.st.DB.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		cols, _ := rows.Columns()
		var out strings.Builder
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&out, "%v\n", vals)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if out.Len() == 0 {
			t.Fatal("no rows for " + q)
		}
		return out.String()
	}
	qs := []string{
		`SELECT * FROM tokens`,
		`SELECT id,password_hash,password_changed_at,totp_enabled,totp_last_step FROM admin`,
		`SELECT * FROM sessions`,
	}
	var before []string
	for _, q := range qs {
		before = append(before, dump(q))
	}
	b := r.appendKey(t)
	if err := r.v.Rotate(ctx, b.Fingerprint()); err != nil {
		t.Fatal(err)
	}
	for i, q := range qs {
		if dump(q) != before[i] {
			t.Fatalf("changed: %s", q)
		}
	}
}
