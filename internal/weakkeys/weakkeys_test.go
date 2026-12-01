package weakkeys

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"
	mathrand "math/rand"
	"slices"
	"testing"
)

func fromHex(t testing.TB, s string) *big.Int {
	t.Helper()
	n, ok := new(big.Int).SetString(s, 16)
	if !ok {
		t.Fatal("invalid hex")
	}
	return n
}

func honestModuli(t testing.TB) []*big.Int {
	t.Helper()
	return []*big.Int{fromHex(t, honest2048), fromHex(t, honest3072), fromHex(t, honest4096)}
}

func TestCheck(t *testing.T) {
	for _, tc := range []struct {
		name    string
		modulus string
		want    error
	}{
		{"honest 2048", honest2048, nil},
		{"honest 3072", honest3072, nil},
		{"honest 4096", honest4096, nil},
		{"close factors, badkeys", vectorCloseFactorsBadkeys, ErrCloseFactors},
		{"close factors, Paranoid", vectorCloseFactorsParanoid, ErrCloseFactors},
		{"ROCA, badkeys", vectorROCABadkeys, ErrROCA},
		{"ROCA, Paranoid", vectorROCAParanoid, ErrROCA},
	} {
		// The exponent doesn't matter.
		for _, e := range []int{3, 65537} {
			err := Check(&rsa.PublicKey{N: fromHex(t, tc.modulus), E: e})
			if err != tc.want {
				t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
			}
		}
	}

	honest := fromHex(t, honest2048)
	for factor, want := range map[int64]error{2: ErrSmallFactor, 3: ErrSmallFactor, 751: ErrSmallFactor, 757: nil} {
		n := new(big.Int).Mul(honest, big.NewInt(factor))
		if err := Check(&rsa.PublicKey{N: n, E: 65537}); err != want {
			t.Errorf("modulus with factor %d: got %v, want %v", factor, err, want)
		}
	}

	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(&ecdsaKey.PublicKey); err != nil {
		t.Errorf("ECDSA key: %v", err)
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(mldsaKey.PublicKey()); err != nil {
		t.Errorf("ML-DSA key: %v", err)
	}

	// Keys that are not checked are errors, but not weak keys.
	ed25519Key, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, pk := range map[string]any{
		"nil":                nil,
		"nil RSA key":        (*rsa.PublicKey)(nil),
		"no modulus":         &rsa.PublicKey{E: 65537},
		"negative modulus":   &rsa.PublicKey{N: new(big.Int).Neg(honest), E: 65537},
		"2047-bit modulus":   &rsa.PublicKey{N: new(big.Int).Rsh(honest, 1), E: 65537},
		"8193-bit modulus":   &rsa.PublicKey{N: new(big.Int).Lsh(honest, 8193-2048), E: 65537},
		"RSA key by value":   rsa.PublicKey{N: honest, E: 65537},
		"Ed25519 key":        ed25519Key,
		"ECDSA key by value": ecdsaKey.PublicKey,
	} {
		err := Check(pk)
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		for _, weak := range []error{ErrSmallFactor, ErrROCA, ErrCloseFactors} {
			if errors.Is(err, weak) {
				t.Errorf("%s: got %v", name, err)
			}
		}
	}
	// The largest supported modulus.
	n := new(big.Int).Lsh(honest, 8192-2048)
	if err := Check(&rsa.PublicKey{N: n, E: 65537}); err != ErrSmallFactor {
		t.Errorf("8192-bit even modulus: got %v", err)
	}
}

func TestSmallFactor(t *testing.T) {
	if len(primes) != 133 || primes[0] != 2 || primes[len(primes)-1] != 751 {
		t.Fatalf("unexpected primes: %v", primes)
	}
	for _, p := range primes {
		if !big.NewInt(int64(p)).ProbablyPrime(20) {
			t.Errorf("%d is not prime", p)
		}
	}
	for _, n := range honestModuli(t) {
		if hasSmallFactor(n) {
			t.Error("honest modulus has a small factor")
		}
		for _, p := range primes {
			if !hasSmallFactor(new(big.Int).Mul(n, big.NewInt(int64(p)))) {
				t.Errorf("factor %d was not found", p)
			}
		}
		// The next primes are 757 and 761.
		for _, p := range []int64{757, 761, 757 * 761} {
			if hasSmallFactor(new(big.Int).Mul(n, big.NewInt(p))) {
				t.Errorf("factor %d was found", p)
			}
		}
	}
}

// The tables of the detector in github.com/crocs-muni/roca, roca/detect.py:
// the primes, and for each a bit mask of the remainders of its fingerprint.
var (
	upstreamROCAPrimes = []uint{3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43,
		47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127,
		131, 137, 139, 149, 151, 157, 163, 167}
	upstreamROCAPrints = []string{"6", "30", "126", "1026", "5658", "107286",
		"199410", "8388606", "536870910", "2147483646", "67109890",
		"2199023255550", "8796093022206", "140737488355326",
		"5310023542746834", "576460752303423486", "1455791217086302986",
		"147573952589676412926", "20052041432995567486",
		"6041388139249378920330", "207530445072488465666",
		"9671406556917033397649406",
		"618970019642690137449562110",
		"79228162521181866724264247298",
		"2535301200456458802993406410750",
		"1760368345969468176824550810518",
		"50079290986288516948354744811034",
		"473022961816146413042658758988474",
		"10384593717069655257060992658440190",
		"144390480366845522447407333004847678774",
		"2722258935367507707706996859454145691646",
		"174224571863520493293247799005065324265470",
		"696898287454081973172991196020261297061886",
		"713623846352979940529142984724747568191373310",
		"1800793591454480341970779146165214289059119882",
		"126304807362733370595828809000324029340048915994",
		"11692013098647223345629478661730264157247460343806",
		"187072209578355573530071658587684226515959365500926"}
)

func TestROCAFingerprint(t *testing.T) {
	if !slices.Equal(rocaPrimes, upstreamROCAPrimes) {
		t.Fatalf("primes are %v", rocaPrimes)
	}
	for i, p := range rocaPrimes {
		print, ok := new(big.Int).SetString(upstreamROCAPrints[i], 10)
		if !ok {
			t.Fatal("invalid upstream table")
		}
		if print.BitLen() > int(p) {
			t.Errorf("fingerprint of %d has %d bits", p, print.BitLen())
		}
		for r := range p {
			if rocaPowers[i][r] != (print.Bit(int(r)) == 1) {
				t.Errorf("remainder %d modulo %d: got %v", r, p, rocaPowers[i][r])
			}
		}
	}
	for _, n := range honestModuli(t) {
		if hasROCAFingerprint(n) {
			t.Error("honest modulus has the fingerprint")
		}
	}
	for _, v := range []string{vectorROCABadkeys, vectorROCAParanoid} {
		if !hasROCAFingerprint(fromHex(t, v)) {
			t.Error("vector doesn't have the fingerprint")
		}
	}
}

// fermatRound returns the round of Fermat's factorization method that
// factors n = a² - b², counting from zero.
func fermatRound(t testing.TB, a, n *big.Int) int64 {
	t.Helper()
	// The square root of n, rounded up.
	root := new(big.Int).Sqrt(new(big.Int).Sub(n, one))
	root.Add(root, one)
	round := new(big.Int).Sub(a, root)
	if !round.IsInt64() || round.Sign() < 0 {
		t.Fatalf("unexpected round %v", round)
	}
	return round.Int64()
}

func TestCloseFactors(t *testing.T) {
	for _, n := range honestModuli(t) {
		if hasCloseFactors(n) {
			t.Error("honest modulus has close factors")
		}
		if !hasCloseFactors(new(big.Int).Mul(n, n)) {
			t.Error("square was not found")
		}
	}
	for _, v := range []string{vectorCloseFactorsBadkeys, vectorCloseFactorsParanoid} {
		if !hasCloseFactors(fromHex(t, v)) {
			t.Error("vector doesn't have close factors")
		}
	}

	// For each round, make an odd n = a² - b² = (a + b)(a - b) that is
	// factored by exactly that round: a is that much above the square root of
	// n, rounded up, if b² is at least 2a * round - round².
	rng := mathrand.New(mathrand.NewSource(1))
	for _, bits := range []int{2048, 3072, 4096} {
		for _, round := range []int64{0, 1, 2, 50, 99, 100, 101, fermatRounds - 2,
			fermatRounds - 1, fermatRounds, fermatRounds + 1, 1000, 1 << 20} {
			a := new(big.Int).Lsh(one, uint(bits/2)-1)
			a.Or(a, new(big.Int).Rand(rng, a))
			b2 := new(big.Int).Mul(a, big.NewInt(2*round))
			b2.Sub(b2, big.NewInt(round*round))
			b := new(big.Int).Sqrt(b2)
			if new(big.Int).Mul(b, b).Cmp(b2) < 0 {
				b.Add(b, one)
			}
			if a.Bit(0) == b.Bit(0) {
				b.Add(b, one)
			}
			n := new(big.Int).Mul(new(big.Int).Add(a, b), new(big.Int).Sub(a, b))
			if n.BitLen() < bits-1 || n.Bit(0) == 0 {
				t.Fatalf("unexpected modulus of %d bits", n.BitLen())
			}
			if got := fermatRound(t, a, n); got != round {
				t.Fatalf("modulus is factored by round %d, not %d", got, round)
			}
			if got, want := hasCloseFactors(n), round < fermatRounds; got != want {
				t.Errorf("%d bits, round %d: got %v", bits, round, got)
			}
		}
	}
	if fermatRounds < 100 {
		t.Error("the Baseline Requirements require 100 rounds")
	}
}

func TestIsSquare(t *testing.T) {
	rng := mathrand.New(mathrand.NewSource(2))
	scratch := new(big.Int)
	limit := new(big.Int).Lsh(one, 1100)
	check := func(x *big.Int) {
		t.Helper()
		root := new(big.Int).Sqrt(x)
		want := root.Mul(root, root).Cmp(x) == 0
		if got := isSquare(x, scratch); got != want {
			t.Errorf("isSquare(%v) = %v", x, got)
		}
	}
	for i := range int64(2000) {
		check(big.NewInt(i))
	}
	for range 2000 {
		x := new(big.Int).Rand(rng, limit)
		x.Rsh(x, uint(rng.Intn(1100)))
		check(x)
		// Numbers next to a square pass more of the sieve than random ones.
		x.Mul(x, x)
		check(x)
		check(new(big.Int).Add(x, one))
		check(new(big.Int).Add(x, big.NewInt(sieveProduct*256)))
	}
}

func TestMod(t *testing.T) {
	rng := mathrand.New(mathrand.NewSource(3))
	limit := new(big.Int).Lsh(one, 4096)
	for range 1000 {
		x := new(big.Int).Rand(rng, limit)
		x.Rsh(x, uint(rng.Intn(4096)))
		for _, m := range []uint{1, 2, 3, 167, 751, sieveProduct, 1<<32 - 1} {
			want := new(big.Int).Mod(x, new(big.Int).SetUint64(uint64(m))).Uint64()
			if got := mod(x.Bits(), m); uint64(got) != want {
				t.Errorf("mod(%v, %d) = %d, want %d", x, m, got, want)
			}
		}
	}
}

func BenchmarkCheck(b *testing.B) {
	for _, tc := range []struct{ name, modulus string }{
		{"RSA-2048", honest2048}, {"RSA-3072", honest3072}, {"RSA-4096", honest4096},
	} {
		pk := &rsa.PublicKey{N: fromHex(b, tc.modulus), E: 65537}
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				if err := Check(pk); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
