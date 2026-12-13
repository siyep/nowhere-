package clientexport

import (
	"strings"
	"testing"
)

func TestSplitMihomo(t *testing.T) {
	for _, route := range []string{"cdn-cdn", "cdn-reality", "reality-cdn", "reality-reality"} {
		v := map[string]string{"N_ROUTE": route, "N_TYPE": "xhttp-cdn", "N_DOMAIN": "cdn.example.test", "N_SNI": "target.example.test", "N_UP_ADDR": "192.0.2.1", "N_DOWN_ADDR": "192.0.2.2", "N_PORT": "2053", "N_DOWN_PORT": "8443", "N_PBK": "key", "N_SID": "0123", "N_PATH": "/paired"}
		yaml, err := (inventory{xray: []xrayNode{{2053, "pair", v}}}).mihomo("test")
		if err != nil {
			t.Fatal(err)
		}
		up, down, ok := strings.Cut(yaml, "      download-settings:")
		if !ok || !strings.Contains(down, `server: "192.0.2.2"`) || strings.Count(yaml, `path: "/paired"`) != 2 {
			t.Fatal(yaml)
		}
		for i, leg := range strings.Split(route, "-") {
			section := []string{up, down}[i]
			for _, field := range []string{`public-key: "key"`, `short-id: "0123"`, "support-x25519mlkem768: true", `servername: "target.example.test"`} {
				if strings.Contains(section, field) != (leg == "reality") {
					t.Fatalf("%s: %s", route, yaml)
				}
			}
		}
		if route == "reality-cdn" && !strings.Contains(down, `reality-opts: {public-key: ""}`) {
			t.Fatal("download inherited REALITY")
		}
	}
}
