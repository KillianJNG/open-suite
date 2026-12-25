package opensuite.proxy;

import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

public final class TlsLabPolicyTest {
    public void run() {
        Harness.suite("TLS lab allowlist");

        Harness.test("TLS lab matches exact DNS names on HTTPS only", () -> {
            String hosts = "test.com,api.test.com";
            Expect.isTrue(TlsLabPolicy.matches(hosts, "TEST.com", 443), "case insensitive");
            Expect.isTrue(TlsLabPolicy.matches(hosts, "api.test.com", 443), "second explicit host");
            Expect.isFalse(TlsLabPolicy.matches(hosts, "eviltest.com", 443), "suffix rejected");
            Expect.isFalse(TlsLabPolicy.matches(hosts, "other.test.com", 443), "implicit subdomain rejected");
            Expect.isFalse(TlsLabPolicy.matches(hosts, "test.com", 8443), "other port rejected");
            Expect.isFalse(TlsLabPolicy.matches(hosts, "test.com.", 443), "noncanonical name rejected");
        });

        Harness.test("TLS lab invalid and blank lists fail closed", () -> {
            Expect.isFalse(TlsLabPolicy.matches("", "test.com", 443), "empty list rejected");
            Expect.isFalse(TlsLabPolicy.matches("test.com,*.com", "test.com", 443), "wildcard rejected");
            Expect.isFalse(TlsLabPolicy.matches("test.com,https://api.test.com", "test.com", 443), "URL rejected");
            Expect.isFalse(TlsLabPolicy.matches("test.com,api.test.com:443", "test.com", 443), "port syntax rejected");
        });

        Harness.test("TLS lab cannot fall back to a generated identity", () -> {
            String old = System.getProperty(TlsLabPolicy.HOSTS_PROPERTY);
            System.setProperty(TlsLabPolicy.HOSTS_PROPERTY, "test.com");
            try {
                ProxyListener cfg = new ProxyListener();
                boolean refused = false;
                try { TlsLabPolicy.contextFor("test.com", cfg); }
                catch (java.io.IOException expected) { refused = true; }
                catch (Exception e) { throw new RuntimeException(e); }
                Expect.isTrue(refused, "default CA refused");

                cfg.cert = ProxyListener.Cert.CUSTOM;
                cfg.certFile = "not-a-path-used-by-this-test.p12";
                cfg.redirectHost = "api.test.com";
                refused = false;
                try { TlsLabPolicy.contextFor("test.com", cfg); }
                catch (java.io.IOException expected) {
                    refused = expected.getMessage().contains("no redirect");
                } catch (Exception e) { throw new RuntimeException(e); }
                Expect.isTrue(refused, "redirect refused before reading store");
            } finally {
                if (old == null) System.clearProperty(TlsLabPolicy.HOSTS_PROPERTY);
                else System.setProperty(TlsLabPolicy.HOSTS_PROPERTY, old);
            }
        });
    }
}
