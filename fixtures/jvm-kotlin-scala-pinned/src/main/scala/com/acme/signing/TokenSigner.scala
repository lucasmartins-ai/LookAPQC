package com.acme.signing

import java.security.{KeyPair, KeyPairGenerator}

// Migration note: the Kyber768 draft group was dropped in favour of ML-KEM-768.
object TokenSigner {
  def newSigningKey(): KeyPair = {
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(3072)
    generator.generateKeyPair()
  }
}
