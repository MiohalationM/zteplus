package webclient

import "testing"

func TestIdentityProjectionDropsUnknowns(t *testing.T) {
	pairs, err := projectPairs([]byte(`<Instance><ParaName>FutureSecretKey</ParaName><ParaValue>marker</ParaValue><ParaName>ModelName</ParaName><ParaValue>model</ParaValue><ParaName>Password</ParaName><ParaValue>second-marker</ParaValue></Instance>`), identityField)
	if err != nil || len(pairs) != 1 || pairs["ModelName"] != "model" {
		t.Fatal("identity projection failed")
	}
}
