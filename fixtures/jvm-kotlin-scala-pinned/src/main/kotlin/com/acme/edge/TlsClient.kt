package com.acme.edge

import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters

fun upstreamParameters(params: SSLParameters): SSLParameters {
    params.setNamedGroups(arrayOf("secp256r1", "x25519"))
    return params
}

fun upstreamContext(): SSLContext {
    val context = SSLContext.getInstance("TLSv1.2")
    context.init(null, null, null)
    return context
}
