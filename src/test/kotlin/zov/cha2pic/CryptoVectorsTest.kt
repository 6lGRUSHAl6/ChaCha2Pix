package zov.cha2pic

import kotlin.test.Test
import kotlin.test.assertContentEquals

class CryptoVectorsTest {
    private val rfcKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".hexToBytes()
    private val draftKey = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f".hexToBytes()

    @Test
    fun chacha20BlockRfc8439() {
        val nonce = "000000090000004a00000000".hexToBytes()
        val expected = "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e".hexToBytes()
        assertContentEquals(expected, chacha20BlockBytes(rfcKey, nonce, 1))
    }

    @Test
    fun hChaCha20DraftVector() {
        val nonce = "000000090000004a0000000031415927".hexToBytes()
        val expected = "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc".hexToBytes()
        assertContentEquals(expected, hChaCha20(rfcKey, nonce))
    }

    @Test
    fun xChaCha20KeystreamCounterZero() {
        val nonce = "404142434445464748494a4b4c4d4e4f5051525354555658".hexToBytes()
        val expected = hex(
            """
            1131ce9a2a20ae0d67c8935c7789fa1025c9e5bb720fb96f11354fb97af0bd9a
            adec0863ba60cac8582c48f86cdfc48edd46a48642c5de62ccf11c7b21bf337d
            29624b4b1b140ace53740e405b2168540fd7d630c1f536fecd722fc3cddba7f4
            cca98cf9e47e5e64d115450f9b125b54449ff76141ca620a1f9cfcab2a1a8a25
            5e766a5266b878846120ea64ad99aa479471e63befcbd37cd1c22a221fe46221
            5cf32c74895bf505863ccddd48f62916dc6521f1ec50a5ae08903aa259d9bf60
            7cd8026fba548604f1b6072d91bc91243a5b845f7fd171b02edc5a0a84cf28dd
            241146bc376e3f48df5e7fee1d11048c190a3d3deb0feb64b42d9c6fdeee290f
            a0e6ae2c26c0249ea8c181f7e2ffd100cbe5fd3c4f8271d62b15330cb8fdcf00
            b3df507ca8c924f7017b7e712d15a2eb
            """
        )
        assertContentEquals(expected, XChaCha20(draftKey).keystream(nonce, expected.size, 0))
    }

    @Test
    fun xChaCha20KeystreamCounterOne() {
        val nonce = "404142434445464748494a4b4c4d4e4f5051525354555658".hexToBytes()
        val expected = hex(
            """
            29624b4b1b140ace53740e405b2168540fd7d630c1f536fecd722fc3cddba7f4
            cca98cf9e47e5e64d115450f9b125b54449ff76141ca620a1f9cfcab2a1a8a25
            5e766a5266b878846120ea64ad99aa479471e63befcbd37cd1c22a221fe46221
            5cf32c74895bf505863ccddd48f62916dc6521f1ec50a5ae08903aa259d9bf60
            7cd8026fba548604f1b6072d91bc91243a5b845f7fd171b02edc5a0a84cf28dd
            241146bc376e3f48df5e7fee1d11048c190a3d3deb0feb64b42d9c6fdeee290f
            a0e6ae2c26c0249ea8c181f7e2ffd100cbe5fd3c4f8271d62b15330cb8fdcf00
            b3df507ca8c924f7017b7e712d15a2eb
            """
        )
        assertContentEquals(expected, XChaCha20(draftKey).keystream(nonce, expected.size, 1))
    }

    @Test
    fun poly1305Rfc8439() {
        val key = "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b".hexToBytes()
        val message = "43727970746f6772617068696320466f72756d2052657365617263682047726f7570".hexToBytes()
        val expected = "a8061dc1305136c6c22b8baf0c0127a9".hexToBytes()
        assertContentEquals(expected, Poly1305.macMessage(key, message))
    }

    @Test
    fun aeadXChaCha20Poly1305DraftVector() {
        val nonce = "404142434445464748494a4b4c4d4e4f5051525354555657".hexToBytes()
        val aad = "50515253c0c1c2c3c4c5c6c7".hexToBytes()
        val plaintext = hex(
            """
            4c616469657320616e642047656e746c656d656e206f662074686520636c6173
            73206f66202739393a204966204920636f756c64206f6666657220796f75206f
            6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73
            637265656e20776f756c642062652069742e
            """
        )
        val expectedCiphertext = hex(
            """
            bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb
            731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452
            2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9
            21f9664c97637da9768812f615c68b13b52e
            """
        )
        val expectedTag = "c0875924c1c7987947deafd8780acf49".hexToBytes()

        val sealed = XChaCha20Poly1305.seal(draftKey, nonce, plaintext, aad)
        assertContentEquals(expectedCiphertext, sealed.ciphertext)
        assertContentEquals(expectedTag, sealed.tag)
        assertContentEquals(
            plaintext,
            XChaCha20Poly1305.open(draftKey, nonce, sealed.ciphertext, sealed.tag, aad)
        )
    }

    private fun hex(block: String): ByteArray = block.trimIndent().replace("\n", "").hexToBytes()
}
