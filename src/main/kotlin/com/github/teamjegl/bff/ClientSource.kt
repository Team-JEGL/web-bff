package com.github.teamjegl.bff

import jakarta.servlet.http.HttpServletRequest
import java.math.BigInteger
import java.net.Inet4Address
import java.net.InetAddress

private const val FORWARDED_FOR = "X-Forwarded-For"
private const val IPV6_SUBNET_BITS = 64

/** An address or CIDR block. Rejects host names, whole address families and blocks with host bits set. */
internal class AddressRange(
    text: String,
) {
    private val base = requireNotNull(parseAddress(text.substringBefore('/'))) { "invalid trusted proxy address" }
    private val size = base.address.size * Byte.SIZE_BITS
    private val bits = if ('/' in text) requireNotNull(text.substringAfter('/').toIntOrNull()) { "invalid trusted proxy prefix" } else size

    init {
        require(bits in 1..size) { "invalid trusted proxy prefix" }
        require(base.prefix(bits).shiftLeft(size - bits) == base.prefix(size)) { "trusted proxy block has host bits set" }
    }

    operator fun contains(address: InetAddress) = address.address.size == base.address.size && address.prefix(bits) == base.prefix(bits)
}

/**
 * Identifies where a request came from. The connected peer counts unless it is a configured proxy. Only the entry such a proxy
 * appended (the last one) is used: earlier entries are client input, so an unusable last entry falls back to the proxy itself.
 */
internal class ClientSource(
    trustedProxies: List<String>,
) {
    private val trusted = trustedProxies.map(::AddressRange)

    fun of(request: HttpServletRequest): String {
        val peer = requireNotNull(parseAddress(request.remoteAddr.orEmpty().substringBefore('%')))
        if (trusted.none { peer in it }) return group(peer)
        val last =
            request
                .getHeaders(FORWARDED_FOR)
                .toList()
                .lastOrNull()
                ?.substringAfterLast(',')
        return group(last?.let { parseAddress(it.trim()) } ?: peer)
    }

    private fun group(address: InetAddress): String =
        if (address is Inet4Address) address.hostAddress else "${address.prefix(IPV6_SUBNET_BITS).toString(16)}/$IPV6_SUBNET_BITS"
}

private val ipv4 = Regex("""\d{1,3}(\.\d{1,3}){3}""")
private val ipv6 = Regex("[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")

/** Never resolves names. IPv4-mapped IPv6 addresses become IPv4 so both spellings share one identity. */
private fun parseAddress(text: String): InetAddress? =
    if (!ipv4.matches(text) && !ipv6.matches(text)) {
        null
    } else {
        try {
            InetAddress.ofLiteral(text)
        } catch (_: IllegalArgumentException) {
            null
        }
    }

private fun InetAddress.prefix(bits: Int): BigInteger = BigInteger(1, address).shiftRight(address.size * Byte.SIZE_BITS - bits)
