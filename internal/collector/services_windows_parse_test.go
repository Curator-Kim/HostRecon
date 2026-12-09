package collector

import "testing"

func TestParseWindowsServices(t *testing.T) {
	out := []byte(`SERVICE_NAME: nginx
DISPLAY_NAME: Nginx
        STATE              : 4  RUNNING
SERVICE_NAME: redis
SERVICE_NAME: nginx
`)
	got := parseWindowsServices(out)
	if len(got) != 2 || got[0] != "nginx" || got[1] != "redis" {
		t.Fatalf("services=%v", got)
	}
}

func TestParseWindowsTasklist(t *testing.T) {
	out := []byte(`"nginx.exe","1234","Console","1","10,000 K"
"redis-server.exe","2345","Console","1","8,000 K"
"nginx.exe","3456","Console","1","10,000 K"
`)
	got, err := parseWindowsTasklist(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "nginx.exe" || got[1].Name != "redis-server.exe" {
		t.Fatalf("processes=%v", got)
	}
}
