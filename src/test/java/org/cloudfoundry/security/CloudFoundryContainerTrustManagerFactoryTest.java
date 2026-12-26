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

import org.junit.Test;

import javax.net.ssl.X509TrustManager;
import java.io.InputStream;
import java.nio.file.Files;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import javax.net.ssl.TrustManager;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.LogRecord;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

public final class CloudFoundryContainerTrustManagerFactoryTest extends AbstractLoggingTest {

    @Test
    public void customTrustManager() throws NoSuchProviderException, NoSuchAlgorithmException, CertificateException, KeyStoreException, IOException {
        CloudFoundryContainerTrustManagerFactory.PKIXFactory factory = new CloudFoundryContainerTrustManagerFactory.PKIXFactory(Paths.get("src/test/resources/server-certificates-48.pem"));
        factory.engineInit(getKeyStore());

        TrustManager trustManager = factory.engineGetTrustManagers()[0];
        assertThat(trustManager).isInstanceOf(DelegatingX509ExtendedTrustManager.class);
        assertThat(((DelegatingX509ExtendedTrustManager) trustManager).size()).isEqualTo(2);
    }

    @Test
    public void defaultTrustManagerForNullCertificatesLocation() throws CertificateException, NoSuchAlgorithmException, KeyStoreException, IOException, NoSuchProviderException {
        CloudFoundryContainerTrustManagerFactory.PKIXFactory factory = new CloudFoundryContainerTrustManagerFactory.PKIXFactory(null);
        factory.engineInit(getKeyStore());

        TrustManager trustManager = factory.engineGetTrustManagers()[0];
        assertThat(trustManager).isInstanceOf(DelegatingX509ExtendedTrustManager.class);
        assertThat(((DelegatingX509ExtendedTrustManager) trustManager).size()).isEqualTo(1);
    }

    private static final String JVM_TRUST_MANAGER_ENABLED = "org.cloudfoundry.security.trustmanager.jvm.enabled";

    private static final Path CONTAINER_CERTIFICATES = Paths.get("src/test/resources/server-certificates-48.pem");

    @Test
    public void jvmTrustManagerCanBeDisabled() throws Exception {
        withProperty(JVM_TRUST_MANAGER_ENABLED, "false", () -> withIsolatedTrustManager(CONTAINER_CERTIFICATES, trustManager -> {
            assertThat(((X509TrustManager) trustManager).getAcceptedIssuers()).hasSize(48);
        }));
    }

    @Test
    public void jvmTrustManagerStaysEnabledForOtherValues() throws Exception {
        withProperty(JVM_TRUST_MANAGER_ENABLED, "true", () -> withIsolatedTrustManager(CONTAINER_CERTIFICATES, trustManager -> {
            assertThat(((X509TrustManager) trustManager).getAcceptedIssuers().length).isGreaterThan(48);
        }));
    }

    // Disabling the JVM trust must never end in a trust manager that accepts everything.
    @Test
    public void jvmTrustManagerDisabledWithoutContainerCertificatesTrustsNothing() throws Exception {
        List<X509Certificate> certificates = new ArrayList<>();
        try (InputStream in = Files.newInputStream(CONTAINER_CERTIFICATES)) {
            for (Certificate certificate : CertificateFactory.getInstance("X.509").generateCertificates(in)) {
                certificates.add((X509Certificate) certificate);
            }
        }
        X509Certificate[] chain = new X509Certificate[]{certificates.get(0)};

        withProperty(JVM_TRUST_MANAGER_ENABLED, "false", () -> withIsolatedTrustManager(Paths.get("src/test/resources/missing.pem"), trustManager -> {
            assertThat(((X509TrustManager) trustManager).getAcceptedIssuers()).isEmpty();
            assertThatThrownBy(() -> ((X509TrustManager) trustManager).checkServerTrusted(chain, "RSA")).isInstanceOf(CertificateException.class);
        }));
    }

    // Logging the summary at INFO for every factory init (e.g. per new connection) was the problem fixed in #17.
    @Test
    public void logsSummaryAtInfoOnceThenAtFine() throws Exception {
        String store = System.getProperty("javax.net.ssl.trustStore");
        String type = System.getProperty("javax.net.ssl.trustStoreType");
        System.clearProperty("javax.net.ssl.trustStore");
        System.clearProperty("javax.net.ssl.trustStoreType");
        List<LogRecord> records;
        try {
            records = recordSummaryOfTwoInitsInIsolatedClassLoader();
        } finally {
            restoreProperty("javax.net.ssl.trustStore", store);
            restoreProperty("javax.net.ssl.trustStoreType", type);
        }

        // With the default configuration there is no trust store line: only the count and the blocklist.
        assertThat(records).extracting(LogRecord::getMessage).noneMatch(m -> m.startsWith("JVM trust store:"));
        assertThat(records).extracting(LogRecord::getLevel).containsExactly(Level.INFO, Level.INFO, Level.FINE, Level.FINE);
    }

    @Test
    public void jvmSummaryContainsCertificateCount() throws Exception {

        assertThat(recordJvmSummary()).extracting(LogRecord::getMessage).anyMatch(m -> m.matches("Adding JVM TrustManager \\(PKIX\\) with \\d+ trusted certificates"));
    }

    @Test
    public void logsSuppliedKeyStoreAsJvmTrustStoreSource() throws Exception {
        List<LogRecord> records = LogRecorder.record(CloudFoundryContainerTrustManagerFactory.PKIXFactory.class, () -> {
            CloudFoundryContainerTrustManagerFactory.PKIXFactory factory = new CloudFoundryContainerTrustManagerFactory.PKIXFactory(null);
            factory.engineInit(getKeyStore());
            factory.engineGetTrustManagers();
        });

        assertThat(records).extracting(LogRecord::getMessage).contains("JVM trust store: KeyStore passed to init");
    }

    // The JDK's default SSL context loads the trust store itself and hands the provider a KeyStore, so the trust store properties must be logged next to that.
    @Test
    public void logsTrustStorePropertiesNextToThePassedKeyStore() throws Exception {
        String store = System.getProperty("javax.net.ssl.trustStore");
        String type = System.getProperty("javax.net.ssl.trustStoreType");
        System.setProperty("javax.net.ssl.trustStore", "custom.p12");
        System.setProperty("javax.net.ssl.trustStoreType", "PKCS12");
        List<LogRecord> records;
        try {
            records = LogRecorder.record(CloudFoundryContainerTrustManagerFactory.PKIXFactory.class, () -> {
                CloudFoundryContainerTrustManagerFactory.PKIXFactory factory = new CloudFoundryContainerTrustManagerFactory.PKIXFactory(null);
                factory.engineInit(getKeyStore());
                factory.engineGetTrustManagers();
            });
        } finally {
            restoreProperty("javax.net.ssl.trustStore", store);
            restoreProperty("javax.net.ssl.trustStoreType", type);
        }

        assertThat(records).extracting(LogRecord::getMessage)
                .contains("JVM trust store: KeyStore passed to init, javax.net.ssl.trustStore=custom.p12, javax.net.ssl.trustStoreType=PKCS12");
    }

    @Test
    public void neverLogsTheTrustStorePassword() throws Exception {
        String password = System.getProperty("javax.net.ssl.trustStorePassword");
        System.setProperty("javax.net.ssl.trustStorePassword", "very-secret-password");
        List<LogRecord> records;
        try {
            records = LogRecorder.record(CloudFoundryContainerTrustManagerFactory.PKIXFactory.class, () -> {
                CloudFoundryContainerTrustManagerFactory.PKIXFactory factory = new CloudFoundryContainerTrustManagerFactory.PKIXFactory(null);
                factory.engineInit(getKeyStore());
                factory.engineGetTrustManagers();
            });
        } finally {
            restoreProperty("javax.net.ssl.trustStorePassword", password);
        }

        assertThat(records).isNotEmpty();
        assertThat(records).extracting(LogRecord::getMessage).noneMatch(m -> m.contains("very-secret-password"));
    }

    @Test
    public void jvmTrustStoreSourceIsCapturedAtInit() throws Exception {
        String original = System.getProperty("javax.net.ssl.trustStore");
        String cacerts = Paths.get(System.getProperty("java.home"), "lib", "security", "cacerts").toString();

        List<LogRecord> records = LogRecorder.record(CloudFoundryContainerTrustManagerFactory.PKIXFactory.class, () -> {
            CloudFoundryContainerTrustManagerFactory.PKIXFactory factory = new CloudFoundryContainerTrustManagerFactory.PKIXFactory(null);
            System.setProperty("javax.net.ssl.trustStore", cacerts);
            try {
                factory.engineInit((KeyStore) null);
            } finally {
                restoreProperty("javax.net.ssl.trustStore", original);
            }
            factory.engineGetTrustManagers();
        });

        assertThat(records).extracting(LogRecord::getMessage)
                .contains("JVM trust store: javax.net.ssl.trustStore=" + cacerts + ", javax.net.ssl.trustStoreType=not set");
    }

    @Test
    public void summaryFailureDoesNotBreakInit() throws Exception {
        String javaHome = System.getProperty("java.home");
        System.setProperty("java.home", "bad\0path");
        try {
            List<LogRecord> records = LogRecorder.record(CloudFoundryContainerTrustManagerFactory.PKIXFactory.class, () -> {
                CloudFoundryContainerTrustManagerFactory.PKIXFactory factory = new CloudFoundryContainerTrustManagerFactory.PKIXFactory(null);
                factory.engineInit((KeyStore) null);
                assertThat(factory.engineGetTrustManagers()).isNotEmpty();
            });

            assertThat(records).extracting(LogRecord::getMessage).contains("Blocked: unavailable (InvalidPathException)");
        } finally {
            System.setProperty("java.home", javaHome);
        }
    }

    // The once-per-JVM state is static, so a fresh class loader gives every run a clean state without test hooks in the main code.
    private List<LogRecord> recordSummaryOfTwoInitsInIsolatedClassLoader() throws Exception {
        URL classes = Paths.get("target/classes").toUri().toURL();
        try (URLClassLoader isolated = new URLClassLoader(new URL[]{classes}, ClassLoader.getSystemClassLoader().getParent())) {
            Class<?> factoryClass = isolated.loadClass(CloudFoundryContainerTrustManagerFactory.PKIXFactory.class.getName());
            Constructor<?> constructor = factoryClass.getDeclaredConstructor(Path.class);
            constructor.setAccessible(true);
            Method init = factoryClass.getSuperclass().getDeclaredMethod("engineInit", KeyStore.class);
            init.setAccessible(true);
            Method getTrustManagers = factoryClass.getSuperclass().getDeclaredMethod("engineGetTrustManagers");
            getTrustManagers.setAccessible(true);

            return filterSummary(LogRecorder.record(CloudFoundryContainerTrustManagerFactory.PKIXFactory.class, () -> {
                for (int i = 0; i < 2; i++) {
                    Object factory = constructor.newInstance((Path) null);
                    init.invoke(factory, new Object[]{null});
                    getTrustManagers.invoke(factory);
                }
            }));
        }
    }

    private interface Check {

        void run(TrustManager trustManager) throws Exception;
    }

    private interface Action {

        void run() throws Exception;
    }

    private static void withProperty(String key, String value, Action action) throws Exception {
        String original = System.getProperty(key);
        System.setProperty(key, value);
        try {
            action.run();
        } finally {
            restoreProperty(key, original);
        }
    }

    // A fresh class loader gives the static container trust manager a clean state without test hooks in the main code.
    private void withIsolatedTrustManager(Path certificates, Check check) throws Exception {
        URL classes = Paths.get("target/classes").toUri().toURL();
        try (URLClassLoader isolated = new ProviderClassLoader(classes)) {
            Class<?> factoryClass = isolated.loadClass(CloudFoundryContainerTrustManagerFactory.PKIXFactory.class.getName());
            Constructor<?> constructor = factoryClass.getDeclaredConstructor(Path.class);
            constructor.setAccessible(true);
            Method init = factoryClass.getSuperclass().getDeclaredMethod("engineInit", KeyStore.class);
            init.setAccessible(true);
            Method getTrustManagers = factoryClass.getSuperclass().getDeclaredMethod("engineGetTrustManagers");
            getTrustManagers.setAccessible(true);

            Object factory = constructor.newInstance(certificates);
            init.invoke(factory, new Object[]{null});
            check.run(((TrustManager[]) getTrustManagers.invoke(factory))[0]);
        }
    }

    // Loads the provider classes from target/classes in this loader, so their static state is fresh, and everything else from the test class path.
    private static final class ProviderClassLoader extends URLClassLoader {

        ProviderClassLoader(URL classes) {
            super(new URL[]{classes}, ClassLoader.getSystemClassLoader());
        }

        @Override
        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            if (!name.startsWith("org.cloudfoundry.security.")) {
                return super.loadClass(name, resolve);
            }
            synchronized (getClassLoadingLock(name)) {
                Class<?> loaded = findLoadedClass(name);
                if (loaded == null) {
                    loaded = findClass(name);
                }
                return loaded;
            }
        }
    }

    private static void restoreProperty(String key, String value) {
        if (value == null) {
            System.clearProperty(key);
        } else {
            System.setProperty(key, value);
        }
    }

    private List<LogRecord> recordJvmSummary() throws Exception {
        List<LogRecord> records = LogRecorder.record(CloudFoundryContainerTrustManagerFactory.PKIXFactory.class, () -> {
            CloudFoundryContainerTrustManagerFactory.PKIXFactory factory = new CloudFoundryContainerTrustManagerFactory.PKIXFactory(null);
            factory.engineInit(getKeyStore());
            factory.engineGetTrustManagers();
        });

        return filterSummary(records);
    }

    private static List<LogRecord> filterSummary(List<LogRecord> records) {
        List<LogRecord> summary = new ArrayList<>();
        for (LogRecord record : records) {
            String message = record.getMessage();
            if (message.startsWith("Adding JVM TrustManager") || message.startsWith("JVM trust store:")
                    || message.startsWith("Blocked:")) {
                summary.add(record);
            }
        }

        return summary;
    }

    private KeyStore getKeyStore() throws KeyStoreException, CertificateException, NoSuchAlgorithmException, IOException {
        KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
        keyStore.load(null);
        return keyStore;
    }

}