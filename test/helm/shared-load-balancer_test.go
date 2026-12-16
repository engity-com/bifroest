//go:build helm_integration

package helm_test

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func sharedLoadBalancerValues(t *testing.T, acme bool) map[string]any {
	t.Helper()
	values := tlsValues(t)
	profile(values, acme)
	service := values["service"].(map[string]any)
	service["http"].(map[string]any)["enabled"] = true
	service["sharedLoadBalancer"].(map[string]any)["enabled"] = true
	return values
}

func TestHelmSharedLoadBalancerRendersBothTCPPorts(t *testing.T) {
	for _, mode := range []string{"split", "shared", "named-acme", "challenge-only"} {
		t.Run(mode, func(t *testing.T) {
			acme := mode == "named-acme" || mode == "challenge-only"
			values := sharedLoadBalancerValues(t, acme)
			service := values["service"].(map[string]any)
			shared := service["sharedLoadBalancer"].(map[string]any)
			shared["enabled"] = mode != "split"
			policy := values["networkPolicy"].(map[string]any)
			policy["sshPeers"] = []any{map[string]any{"ipBlock": map[string]any{"cidr": "192.0.2.0/24"}}}
			policy["httpPeers"] = []any{map[string]any{"ipBlock": map[string]any{"cidr": "198.51.100.0/24"}}}
			sshPort, httpPort, httpTargetPort := 22, 443, 8443
			name := "tls-test-bifroest-public"
			if mode == "shared" {
				sshPort, httpPort, httpTargetPort = 222, 444, 9443
				service["ssh"].(map[string]any)["port"] = sshPort
				service["http"].(map[string]any)["port"] = httpPort
				service["http"].(map[string]any)["targetPort"] = httpTargetPort
				config(values)["http"].(map[string]any)["addresses"] = []string{":9443"}
			}
			if acme {
				name = "gateway-public"
				shared["name"] = name
				shared["publishNotReadyAddresses"] = true
			}
			if mode == "challenge-only" {
				config(values)["http"].(map[string]any)["enabled"] = "acmeTlsAlpnOnly"
			}
			if mode != "split" {
				shared["annotations"] = map[string]any{"example.com/profile": "tcp"}
				shared["sessionAffinity"] = "ClientIP"
				shared["loadBalancerSourceRanges"] = []string{"203.0.113.0/24"}
			}
			documents, err := helm(t, values)
			require.NoError(t, err)
			validateRenderedConfiguration(t, documents)

			services := map[string]map[string]any{}
			targetPorts := map[string]int{}
			var rules map[int]any
			const headless = "tls-test-bifroest-headless"
			for _, document := range documents {
				switch document["kind"] {
				case "Service":
					metadata := document["metadata"].(map[string]any)
					services[metadata["name"].(string)] = document
				case "StatefulSet":
					spec := document["spec"].(map[string]any)
					require.Equal(t, headless, spec["serviceName"])
					pod := spec["template"].(map[string]any)["spec"].(map[string]any)
					for _, value := range pod["containers"].([]any)[0].(map[string]any)["ports"].([]any) {
						port := value.(map[string]any)
						targetPorts[port["name"].(string)] = port["containerPort"].(int)
					}
				case "NetworkPolicy":
					rules = map[int]any{}
					for _, value := range document["spec"].(map[string]any)["ingress"].([]any) {
						rule := value.(map[string]any)
						port := rule["ports"].([]any)[0].(map[string]any)["port"].(int)
						rules[port] = rule["from"]
					}
				}
			}
			require.Contains(t, services, headless)
			headlessSpec := services[headless]["spec"].(map[string]any)
			require.Equal(t, "None", headlessSpec["clusterIP"])
			require.Equal(t, map[string]int{"monitoring": 9090, "ssh": 2222, "http": httpTargetPort}, targetPorts)
			require.Equal(t, map[int]any{2222: policy["sshPeers"], httpTargetPort: policy["httpPeers"]}, rules)
			ssh := map[string]any{"name": "ssh", "port": sshPort, "targetPort": "ssh", "protocol": "TCP"}
			http := map[string]any{"name": "http", "port": httpPort, "targetPort": "http", "protocol": "TCP"}
			if mode == "split" {
				require.Len(t, services, 3)
				for _, port := range []map[string]any{ssh, http} {
					serviceName := "tls-test-bifroest-" + port["name"].(string)
					require.Contains(t, services, serviceName)
					spec := services[serviceName]["spec"].(map[string]any)
					require.Equal(t, "ClusterIP", spec["type"])
					require.Equal(t, []any{port}, spec["ports"])
				}
				return
			}
			require.Len(t, services, 2, "only the headless and shared Services are rendered")
			require.Contains(t, services, name)
			metadata := services[name]["metadata"].(map[string]any)
			require.Equal(t, shared["annotations"], metadata["annotations"])
			spec := services[name]["spec"].(map[string]any)
			require.Equal(t, headlessSpec["selector"], spec["selector"])
			require.Equal(t, "LoadBalancer", spec["type"])
			require.Equal(t, "ClientIP", spec["sessionAffinity"])
			require.Equal(t, []any{"203.0.113.0/24"}, spec["loadBalancerSourceRanges"])
			require.Equal(t, acme, spec["publishNotReadyAddresses"])
			require.Equal(t, []any{ssh, http}, spec["ports"])
		})
	}
}

func TestHelmRejectsInvalidSharedLoadBalancerSettings(t *testing.T) {
	for _, tt := range []struct {
		name, message string
		change        func(values, ssh, http, shared map[string]any)
	}{
		{"missing HTTP port", "requires both service.ssh.enabled and service.http.enabled", func(_, _, http, _ map[string]any) {
			http["enabled"] = false
		}},
		{"duplicate public ports", "distinct SSH and HTTP Service ports", func(_, ssh, _, _ map[string]any) {
			ssh["port"] = 443
		}},
		{"collision with headless Service", "must not match the headless Service", func(_, _, _, shared map[string]any) {
			shared["name"] = "tls-test-bifroest-headless"
		}},
		{"invalid name", "name", func(_, _, _, shared map[string]any) {
			shared["name"] = "INVALID"
		}},
		{"ingress", "cannot be combined with ingress.enabled", func(values, _, _, _ map[string]any) {
			values["ingress"].(map[string]any)["enabled"] = true
		}},
		{"reverse proxy backend", "requires direct HTTP TLS termination", func(values, _, _, _ map[string]any) {
			http := config(values)["http"].(map[string]any)
			http["tls"] = nil
			http["upstream"] = map[string]any{"mode": "reverseProxy", "trustedPeers": []string{"192.0.2.0/24"}}
		}},
		{"disabled SSH listener", "requires configuration.ssh.enabled", func(values, _, _, _ map[string]any) {
			config(values)["ssh"].(map[string]any)["enabled"] = false
		}},
		{"per-port source ranges", "replaces service.ssh settings", func(_, ssh, _, _ map[string]any) {
			ssh["loadBalancerSourceRanges"] = []string{"192.0.2.0/24"}
		}},
		{"per-port annotations", "replaces service.http settings", func(_, _, http, _ map[string]any) {
			http["annotations"] = map[string]any{"example.com/profile": "tcp"}
		}},
		{"ACME without pre-readiness forwarding", "direct ACME requires Service port 443 and publishNotReadyAddresses", func(values, _, _, _ map[string]any) {
			profile(values, true)
		}},
		{"ACME on nonstandard public port", "direct ACME requires Service port 443 and publishNotReadyAddresses", func(values, _, http, shared map[string]any) {
			profile(values, true)
			shared["publishNotReadyAddresses"], http["port"] = true, 8443
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values := sharedLoadBalancerValues(t, false)
			service := values["service"].(map[string]any)
			tt.change(values, service["ssh"].(map[string]any), service["http"].(map[string]any), service["sharedLoadBalancer"].(map[string]any))
			_, err := helm(t, values)
			require.ErrorContains(t, err, tt.message)
		})
	}
}
