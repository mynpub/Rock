package consensus

import (
	"math"
	"math/big"
	"testing"
)

func TestSubsidyAndTotalIssuance(t *testing.T) {
	initial := new(big.Int).Mul(big.NewInt(500000000), unitsPerRock())
	half := new(big.Int).Rsh(new(big.Int).Set(initial), 1)
	tests := []struct {
		height uint64
		want   *big.Int
	}{
		{0, big.NewInt(0)},
		{1, initial},
		{210000, initial},
		{210001, half},
		{89*HalvingInterval + 1, big.NewInt(0)},
		{math.MaxUint64, big.NewInt(0)},
	}
	for _, tt := range tests {
		if got := Subsidy(tt.height); got.Cmp(tt.want) != 0 {
			t.Errorf("subsidy(%d) = %s, want %s", tt.height, got, tt.want)
		}
	}
	total := new(big.Int)
	for era := uint64(0); era < 89; era++ {
		reward := Subsidy(era*HalvingInterval + 1)
		total.Add(total, reward.Mul(reward, new(big.Int).SetUint64(HalvingInterval)))
	}
	shortfall := new(big.Int).Sub(SupplyCap(), total)
	if shortfall.Cmp(big.NewInt(6930000)) != 0 {
		t.Fatalf("issuance shortfall = %s units, want 6930000", shortfall)
	}
}

func TestMaturityBoundaries(t *testing.T) {
	for _, tt := range []struct{ height, want uint64 }{
		{1, 100}, {143, 100}, {144, 200}, {287, 200}, {288, 300},
		{6047, 4200}, {6048, 4300}, {6191, 4300}, {6192, 4320},
		{math.MaxUint64, 4320},
	} {
		if got := Maturity(tt.height); got != tt.want {
			t.Errorf("maturity(%d) = %d, want %d", tt.height, got, tt.want)
		}
	}
	if Mature(144, 343) || !Mature(144, 344) || Mature(math.MaxUint64, 0) {
		t.Fatal("incorrect maturity boundary")
	}
}

func TestCompactTargetsAndWork(t *testing.T) {
	for _, bits := range []uint32{MainnetBits, MaxTargetBits, 0x01010000, 0x1d00ffff} {
		target, err := Target(bits)
		if err != nil {
			t.Fatalf("Target(%08x): %v", bits, err)
		}
		if encoded, err := Compact(target); err != nil || encoded != bits {
			t.Fatalf("round trip %08x: %08x, %v", bits, encoded, err)
		}
	}
	for _, bits := range []uint32{0, 0x1d80ffff, 0x22010000, 0x02000100, 0x21010000} {
		if _, err := Target(bits); err == nil {
			t.Errorf("accepted invalid target %08x", bits)
		}
	}
	work, err := Work(MainnetBits)
	if err != nil || work.Cmp(big.NewInt(6000030)) != 0 {
		t.Fatalf("initial work = %v, %v", work, err)
	}
}

func TestRetargetClamp(t *testing.T) {
	for _, tt := range []struct {
		bits        uint32
		first, last uint64
		want        uint32
	}{
		{MainnetBits, 10, 10 + TargetTimespan, MainnetBits},
		{MainnetBits, 100, 0, 0x1e00b2f4},
		{MainnetBits, 0, TargetTimespan * 4, 0x1e0b2f4c},
		{MaxTargetBits, 0, TargetTimespan * 4, MaxTargetBits},
		{0x01010000, 0, 0, 0x01010000},
	} {
		got, err := Retarget(tt.bits, tt.first, tt.last)
		if err != nil || got != tt.want {
			t.Errorf("retarget(%08x, %d, %d) = %08x, %v, want %08x",
				tt.bits, tt.first, tt.last, got, err, tt.want)
		}
	}
}

func TestHashTargetComparison(t *testing.T) {
	target, err := Target(MainnetBits)
	if err != nil {
		t.Fatal(err)
	}

	toLittleEndian := func(n *big.Int) [32]byte {
		var hash [32]byte
		bytes := n.FillBytes(make([]byte, 32))
		for i := range hash {
			hash[i] = bytes[len(hash)-1-i]
		}
		return hash
	}
	for _, tt := range []struct {
		value *big.Int
		want  bool
	}{
		{new(big.Int).Sub(new(big.Int).Set(target), big.NewInt(1)), true},
		{target, true},
		{new(big.Int).Add(new(big.Int).Set(target), big.NewInt(1)), false},
	} {
		got, err := MeetsTarget(toLittleEndian(tt.value), MainnetBits)
		if err != nil || got != tt.want {
			t.Errorf("MeetsTarget(%s) = %v, %v, want %v", tt.value, got, err, tt.want)
		}
	}

}

func TestKeyBlockHeight(t *testing.T) {
	if _, err := KeyBlockHeight(0); err == nil {
		t.Fatal("genesis should use its separate derived key")
	}
	for _, tt := range []struct{ height, want uint64 }{
		{1, 0}, {2111, 0}, {2112, 2048}, {4159, 2048},
		{4160, 4096}, {math.MaxUint64, ((math.MaxUint64 - 64) / 2048) * 2048},
	} {
		got, err := KeyBlockHeight(tt.height)
		if err != nil || got != tt.want {
			t.Errorf("KeyBlockHeight(%d) = %d, %v, want %d", tt.height, got, err, tt.want)
		}
	}
}
