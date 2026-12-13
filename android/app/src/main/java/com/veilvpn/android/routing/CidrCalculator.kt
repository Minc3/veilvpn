package com.veilvpn.android.routing

/**
 * Pure IPv4 CIDR parser and binary-prefix subtraction calculator.
 * Computes exact disjoint routes for `included \ excluded` so split IP routing and
 * DNS bypass work identically across all Android versions (API 26+) and both WireGuard & VeilTLS.
 */
data class IPv4Cidr(
    val network: UInt,
    val prefixLength: Int
) {
    init {
        require(prefixLength in 0..32) { "Invalid IPv4 prefix length: $prefixLength" }
    }

    val mask: UInt
        get() = if (prefixLength == 0) 0u else (0xFFFFFFFFu shl (32 - prefixLength))

    val normalizedNetwork: UInt
        get() = network and mask

    val endAddress: UInt
        get() = normalizedNetwork or mask.inv()

    fun contains(other: IPv4Cidr): Boolean {
        if (other.prefixLength < prefixLength) return false
        return (other.normalizedNetwork and mask) == normalizedNetwork
    }

    fun overlaps(other: IPv4Cidr): Boolean {
        return contains(other) || other.contains(this)
    }

    fun split(): Pair<IPv4Cidr, IPv4Cidr> {
        require(prefixLength < 32) { "Cannot split /32 host prefix" }
        val nextLen = prefixLength + 1
        val bit = 1u shl (32 - nextLen)
        val left = IPv4Cidr(normalizedNetwork, nextLen)
        val right = IPv4Cidr(normalizedNetwork or bit, nextLen)
        return left to right
    }

    fun addressString(): String {
        val n = normalizedNetwork
        val a = (n shr 24) and 0xFFu
        val b = (n shr 16) and 0xFFu
        val c = (n shr 8) and 0xFFu
        val d = n and 0xFFu
        return "$a.$b.$c.$d"
    }

    override fun toString(): String = "${addressString()}/$prefixLength"

    companion object {
        fun parse(raw: String): IPv4Cidr? {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return null
            val parts = trimmed.split("/")
            if (parts.size > 2) return null
            val ip = parseIPv4(parts[0]) ?: return null
            val prefix = if (parts.size == 2) {
                parts[1].toIntOrNull() ?: return null
            } else {
                32
            }
            if (prefix !in 0..32) return null
            val mask = if (prefix == 0) 0u else (0xFFFFFFFFu shl (32 - prefix))
            return IPv4Cidr(ip and mask, prefix)
        }

        fun parseIPv4(ip: String): UInt? {
            val octets = ip.trim().split(".")
            if (octets.size != 4) return null
            var result = 0u
            for (o in octets) {
                if (o.isEmpty() || o.length > 3) return null
                val v = o.toIntOrNull() ?: return null
                if (v !in 0..255) return null
                result = (result shl 8) or v.toUInt()
            }
            return result
        }

        fun host(ip: String): IPv4Cidr? {
            val parsed = parseIPv4(ip) ?: return null
            return IPv4Cidr(parsed, 32)
        }
    }
}

object CidrCalculator {
    val LOCAL_LAN_CIDRS = listOf(
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16"
    )

    /**
     * Parses a comma/newline/whitespace-separated list of IPv4 CIDRs or bare IPs.
     * Throws IllegalArgumentException if any non-empty token is invalid.
     */
    fun parseListStrict(items: List<String>): List<IPv4Cidr> {
        val out = mutableListOf<IPv4Cidr>()
        for (item in items) {
            for (tok in item.split(",", "\n", " ", "\t")) {
                val t = tok.trim()
                if (t.isEmpty()) continue
                val parsed = IPv4Cidr.parse(t)
                    ?: throw IllegalArgumentException("Invalid IPv4 CIDR or IP: '$t'")
                out.add(parsed)
            }
        }
        return out
    }

    /**
     * Computes the exact minimal set of disjoint IPv4 CIDRs representing:
     *   (union(included) \ union(excluded)) U forceIncludedHosts
     */
    fun computeEffectiveRoutes(
        included: List<IPv4Cidr>,
        excluded: List<IPv4Cidr>,
        forceIncludedHosts: List<IPv4Cidr> = emptyList()
    ): List<IPv4Cidr> {
        val base = if (included.isEmpty()) listOf(IPv4Cidr(0u, 0)) else included
        var current = coalesce(base)
        for (ex in coalesce(excluded)) {
            val next = mutableListOf<IPv4Cidr>()
            for (inc in current) {
                subtractOne(inc, ex, next)
            }
            current = next
        }
        if (forceIncludedHosts.isNotEmpty()) {
            current = coalesce(current + forceIncludedHosts)
        }
        return coalesce(current)
    }

    private fun subtractOne(target: IPv4Cidr, exclude: IPv4Cidr, out: MutableList<IPv4Cidr>) {
        if (!target.overlaps(exclude)) {
            out.add(target)
            return
        }
        if (exclude.contains(target)) {
            return
        }
        val (left, right) = target.split()
        subtractOne(left, exclude, out)
        subtractOne(right, exclude, out)
    }

    /**
     * Deduplicates, removes subsumed CIDRs, and merges adjacent sibling prefixes.
     */
    fun coalesce(cidrs: List<IPv4Cidr>): List<IPv4Cidr> {
        if (cidrs.isEmpty()) return emptyList()
        val sorted = cidrs
            .map { IPv4Cidr(it.normalizedNetwork, it.prefixLength) }
            .distinct()
            .sortedWith(compareBy<IPv4Cidr> { it.normalizedNetwork }.thenBy { it.prefixLength })

        // Remove entries already covered by an earlier broader CIDR
        val deduped = mutableListOf<IPv4Cidr>()
        for (c in sorted) {
            if (deduped.isEmpty() || !deduped.last().contains(c)) {
                deduped.add(c)
            }
        }

        // Merge adjacent sibling blocks iteratively
        val stack = ArrayDeque<IPv4Cidr>()
        for (c in deduped) {
            var cur = c
            while (stack.isNotEmpty()) {
                val prev = stack.last()
                if (prev.prefixLength == cur.prefixLength && prev.prefixLength > 0) {
                    val parentLen = prev.prefixLength - 1
                    val parentMask = if (parentLen == 0) 0u else (0xFFFFFFFFu shl (32 - parentLen))
                    if ((prev.normalizedNetwork and parentMask) == (cur.normalizedNetwork and parentMask)) {
                        stack.removeLast()
                        cur = IPv4Cidr(prev.normalizedNetwork and parentMask, parentLen)
                        continue
                    }
                }
                break
            }
            stack.addLast(cur)
        }
        return stack.toList()
    }
}
