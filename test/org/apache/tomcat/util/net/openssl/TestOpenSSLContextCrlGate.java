/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net.openssl;

import org.junit.Assert;
import org.junit.Test;

/*
 * Seal: tomcat-native 1.2.21 and earlier crash the JVM when a CRL is set, so
 * a keystore certificate with a CRL fails the connector start on them.
 */
public class TestOpenSSLContextCrlGate {

    @Test
    public void testNativeTooOldForCrl() {
        Assert.assertFalse(OpenSSLContext.isCrlSupportedForKeystoreCertificate(1, 2, 14));
        Assert.assertFalse(OpenSSLContext.isCrlSupportedForKeystoreCertificate(1, 2, 21));
        Assert.assertFalse(OpenSSLContext.isCrlSupportedForKeystoreCertificate(1, 1, 99));
        Assert.assertFalse(OpenSSLContext.isCrlSupportedForKeystoreCertificate(0, 0, 0));
    }

    @Test
    public void testNativeSupportsCrl() {
        Assert.assertTrue(OpenSSLContext.isCrlSupportedForKeystoreCertificate(1, 2, 22));
        Assert.assertTrue(OpenSSLContext.isCrlSupportedForKeystoreCertificate(1, 2, 23));
        Assert.assertTrue(OpenSSLContext.isCrlSupportedForKeystoreCertificate(1, 3, 0));
        Assert.assertTrue(OpenSSLContext.isCrlSupportedForKeystoreCertificate(2, 0, 0));
    }
}
