/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.config;

import org.junit.Test;

import java.time.Instant;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class SrvTxtResolverTest {

    @Test
    public void txt_wildcard_replaced_with_epoch_seconds() {
        // 泛解析：主机名中的 '*' 必须被当前 Unix 秒级时间戳替换，
        // 这样每次超时重连都会查一个新名字，绕开 DNS 缓存。
        final long before = Instant.now().getEpochSecond();
        final String expanded = SrvTxtResolver.expandTxtWildcard("wg-*.txt.example.com");
        final long after = Instant.now().getEpochSecond();

        assertTrue("wildcard should be expanded", !expanded.contains("*"));
        final String prefix = "wg-";
        final String suffix = ".txt.example.com";
        assertTrue(expanded.startsWith(prefix) && expanded.endsWith(suffix));
        final String tsStr = expanded.substring(prefix.length(), expanded.length() - suffix.length());
        final long ts = Long.parseLong(tsStr);
        assertTrue("timestamp must be within call window", ts >= before && ts <= after);
    }

    @Test
    public void txt_wildcard_without_star_is_unchanged() {
        final String host = "wg.txt.example.com";
        assertEquals(host, SrvTxtResolver.expandTxtWildcard(host));
    }

    @Test
    public void consecutive_reconnects_use_fresh_prefix() throws Exception {
        // 每次超时重连都会重新 expandTxtWildcard；相隔 1 秒后前缀必须不同，
        // 保证查询的是新名字、绕开 DNS 缓存。
        final String first = SrvTxtResolver.expandTxtWildcard("wg-*.txt.example.com");
        Thread.sleep(1100);
        final String second = SrvTxtResolver.expandTxtWildcard("wg-*.txt.example.com");
        assertTrue("consecutive expansions must differ to bypass DNS cache", !first.equals(second));
    }

    @Test
    public void parse_ip_port_ipv4_and_ipv6() {
        assertTrue(SrvTxtResolver.parseIpPort("1.2.3.4:51820").isPresent());
        assertTrue(SrvTxtResolver.parseIpPort("[2001:db8::1]:51820").isPresent());
        // 无效值必须拒绝
        assertTrue(!SrvTxtResolver.parseIpPort("0.0.0.0:51820").isPresent());
        assertTrue(!SrvTxtResolver.parseIpPort("1.2.3.4:0").isPresent());
        assertTrue(!SrvTxtResolver.parseIpPort("1.2.3.4:abc").isPresent());
    }

    @Test
    public void reset_resolution_keeps_numeric_endpoint() throws Exception {
        // resetResolution() 不得破坏已解析（数值 IP）端点：重连时若新前缀解析失败，
        // 至少要保留可用的旧地址，对齐 windows "失败不覆盖旧端点"。
        final InetEndpoint ep = InetEndpoint.parse("1.2.3.4:51820");
        assertTrue("数值端点应解析成功", ep.getResolved().isPresent());
        assertEquals("1.2.3.4", ep.getResolved().get().getHost());

        ep.resetResolution();
        assertTrue("reset 后数值端点仍可用", ep.getResolved().isPresent());
        assertEquals("1.2.3.4", ep.getResolved().get().getHost());
    }

    @Test
    public void txt_host_detection() throws Exception {
        final InetEndpoint ep = InetEndpoint.parse("wg-*.txt.example.com:0");
        // 带 * 的 TXT 主机名应被识别，端口 0 是约定标记
        assertTrue(SrvTxtResolver.isTxtHost(ep.getHost()));
        assertEquals("wg-*.txt.example.com", ep.getHost());
        assertEquals(0, ep.getPort());
    }
}
