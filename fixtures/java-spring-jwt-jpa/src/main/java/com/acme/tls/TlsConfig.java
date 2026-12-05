package com.acme.tls;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

public class TlsConfig {
    public SSLParameters clientParameters() throws Exception {
        SSLParameters params = SSLContext.getDefault().getDefaultSSLParameters();
        params.setNamedGroups(new String[] {"secp256r1", "x25519"});
        return params;
    }
}
