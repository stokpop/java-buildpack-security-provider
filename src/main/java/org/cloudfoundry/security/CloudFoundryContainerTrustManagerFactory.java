/*
 * Copyright 2017-2019 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.cloudfoundry.security;

import javax.net.ssl.ManagerFactoryParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.TrustManagerFactorySpi;
import javax.net.ssl.X509ExtendedTrustManager;
import java.lang.reflect.UndeclaredThrowableException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;

abstract class CloudFoundryContainerTrustManagerFactory extends TrustManagerFactorySpi {

    private static final String CA_CERTIFICATES_PROPERTY = "CF_CA_CERTS";

    private static final Path DEFAULT_CA_CERTIFICATES = Paths.get("/etc/ssl/certs/ca-certificates.crt");

    private static final Object MONITOR = new Object();

    private static FileWatchingX509ExtendedTrustManager CACHED_CONTAINER_TRUST_MANAGER;

    private static boolean JVM_SUMMARY_LOGGED;

    private static boolean JVM_DISABLED_LOGGED;

    private final Logger logger = Logger.getLogger(this.getClass().getName());

    private final String algorithm;

    private final Path certificates;

    private final TrustManagerFactory jvmTrustManagerFactory;

    private X509ExtendedTrustManager cachedJvmTrustManager;

    private String jvmTrustSource;

    private CloudFoundryContainerTrustManagerFactory(String algorithm, Path certificates) {
        this.algorithm = algorithm;
        this.certificates = certificates;
        this.jvmTrustManagerFactory = getTrustManagerFactory();

        this.logger.fine(() -> String.format("Algorithm: %s", algorithm));
        this.logger.fine(() -> String.format("Certificates: %s", certificates));
    }

    @Override
    protected final TrustManager[] engineGetTrustManagers() {
        List<X509ExtendedTrustManager> delegates = new ArrayList<>();

        boolean jvmTrustManagerEnabled = CloudFoundryContainerProvider.isEnabled(CloudFoundryContainerProvider.JVM_TRUST_MANAGER_ENABLED);
        if (jvmTrustManagerEnabled) {
            X509ExtendedTrustManager jvmTrustManager = getJvmTrustManager();
            if (jvmTrustManager != null) {
                delegates.add(jvmTrustManager);
            }
        }

        FileWatchingX509ExtendedTrustManager containerTrustManager = getContainerTrustManager();
        if (containerTrustManager != null) {
            delegates.add(containerTrustManager);
        }

        if (!jvmTrustManagerEnabled) {
            logJvmTrustManagerDisabled(containerTrustManager != null);
        }

        return new TrustManager[]{new DelegatingX509ExtendedTrustManager(delegates)};
    }

    @Override
    protected final void engineInit(ManagerFactoryParameters managerFactoryParameters) throws InvalidAlgorithmParameterException {
        this.jvmTrustManagerFactory.init(managerFactoryParameters);
        invalidateJvmTrustManager("ManagerFactoryParameters passed to init");
    }

    @Override
    protected final void engineInit(KeyStore keyStore) throws KeyStoreException {
        this.jvmTrustManagerFactory.init(keyStore);
        // init(null) reads the JVM trust store configuration now, so describe it now rather than when the managers are retrieved.
        // The default SSL context loads the trust store itself and passes it in, so the properties are reported next to that.
        String properties = TrustStoreDiagnostics.jvmTrustStore();
        invalidateJvmTrustManager(keyStore != null ? "KeyStore passed to init" + (properties != null ? ", " + properties : "")
                : properties);
    }

    private static Path getCertificatesLocation() {
        String candidate = System.getenv(CA_CERTIFICATES_PROPERTY);
        return candidate != null ? Paths.get(candidate) : DEFAULT_CA_CERTIFICATES;
    }

    private FileWatchingX509ExtendedTrustManager getContainerTrustManager() {
        synchronized (MONITOR) {
            if (CACHED_CONTAINER_TRUST_MANAGER == null && this.certificates != null && Files.exists(this.certificates)) {
                this.logger.info(() -> String.format("Adding TrustManager for %s", this.certificates));
                CACHED_CONTAINER_TRUST_MANAGER = new FileWatchingX509ExtendedTrustManager(this.certificates, getTrustManagerFactory());
            }

            return CACHED_CONTAINER_TRUST_MANAGER;
        }
    }

    private X509ExtendedTrustManager getJvmTrustManager() {
        synchronized (MONITOR) {
            if (this.cachedJvmTrustManager == null) {
                for (TrustManager candidate : this.jvmTrustManagerFactory.getTrustManagers()) {
                    if (candidate instanceof X509ExtendedTrustManager) {
                        this.cachedJvmTrustManager = (X509ExtendedTrustManager) candidate;
                        logJvmSummary();
                        break;
                    }
                }
            }

            return this.cachedJvmTrustManager;
        }
    }

    // Logged once per JVM, like the JVM summary: factories are created often (e.g. per connection).
    private void logJvmTrustManagerDisabled(boolean containerCertificatesAvailable) {
        synchronized (MONITOR) {
            if (JVM_DISABLED_LOGGED) {
                return;
            }
            JVM_DISABLED_LOGGED = true;
        }

        if (containerCertificatesAvailable) {
            this.logger.info(() -> String.format("JVM TrustManager disabled by %s=false, only trusting %s",
                    CloudFoundryContainerProvider.JVM_TRUST_MANAGER_ENABLED, this.certificates));
        } else {
            this.logger.severe(() -> String.format("JVM TrustManager disabled by %s=false and no certificates found at %s: no certificate will be trusted",
                    CloudFoundryContainerProvider.JVM_TRUST_MANAGER_ENABLED, this.certificates));
        }
    }

    // Logged at INFO once per JVM; factories are created often (e.g. per connection), so later ones log at FINE (see #17).
    private void logJvmSummary() {
        Level level = JVM_SUMMARY_LOGGED ? Level.FINE : Level.INFO;
        JVM_SUMMARY_LOGGED = true;

        this.logger.log(level, TrustStoreDiagnostics.safe(() -> String.format("Adding JVM TrustManager (%s) with %d trusted certificates",
                this.algorithm, this.cachedJvmTrustManager.getAcceptedIssuers().length)));
        if (this.jvmTrustSource != null) {
            this.logger.log(level, () -> String.format("JVM trust store: %s", this.jvmTrustSource));
        }
        this.logger.log(level, TrustStoreDiagnostics.safe(() -> String.format("Blocked: %s", TrustStoreDiagnostics.blocked())));
    }

    private TrustManagerFactory getTrustManagerFactory() {
        try {
            return TrustManagerFactory.getInstance(this.algorithm, "SunJSSE");
        } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
            throw new UndeclaredThrowableException(e);
        }
    }

    private void invalidateJvmTrustManager(String source) {
        synchronized (MONITOR) {
            this.cachedJvmTrustManager = null;
            this.jvmTrustSource = source;
        }
    }

    public static final class PKIXFactory extends CloudFoundryContainerTrustManagerFactory {

        public PKIXFactory() throws NoSuchProviderException, NoSuchAlgorithmException {
            this(getCertificatesLocation());
        }

        PKIXFactory(Path certificates) throws NoSuchAlgorithmException, NoSuchProviderException {
            super("PKIX", certificates);
        }
    }

    public static final class SimpleFactory extends CloudFoundryContainerTrustManagerFactory {

        public SimpleFactory() throws NoSuchProviderException, NoSuchAlgorithmException {
            this(getCertificatesLocation());
        }

        SimpleFactory(Path certificates) throws NoSuchAlgorithmException, NoSuchProviderException {
            super("SunX509", certificates);
        }

    }

}
