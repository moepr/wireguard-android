/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.config;

import org.junit.Test;

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashSet;
import java.util.Objects;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class ConfigTest {

    @Test
    public void handshake_timeout_survives_wgquick_roundtrip() throws Exception {
        // HandshakeTimeout 是 app 私有参数，必须写进持久化文件并在重新解析后保留，
        // 否则 UI 设置的超时值在保存/重启后丢失，自动重连监视器不会启动。
        final String conf = "[Interface]\n"
                + "Address = 10.0.0.2/32\n"
                + "PrivateKey = TFlmmEUC7V7VtiDYLKsbP5rySTKLIZq1yn8lMqK83wo=\n"
                + "HandshakeTimeout = 180\n"
                + "\n[Peer]\n"
                + "PublicKey = vBN7qyUTb5lJtWYJ8LhbPio1Z4RcyBPGnqFBGn6O6Qg=\n"
                + "AllowedIPs = 0.0.0.0/0\n";
        final Config config = Config.parse(new java.io.BufferedReader(new java.io.StringReader(conf)));
        assertEquals(Integer.valueOf(180), config.getInterface().getHandshakeTimeout().orElseThrow());

        // 持久化字符串必须包含该参数
        final String serialized = config.toWgQuickString();
        assertTrue("HandshakeTimeout must be persisted", serialized.contains("HandshakeTimeout = 180"));

        // 重新解析后仍然保留
        final Config reloaded = Config.parse(new java.io.BufferedReader(new java.io.StringReader(serialized)));
        assertEquals(Integer.valueOf(180), reloaded.getInterface().getHandshakeTimeout().orElseThrow());
    }

    @Test(expected = BadConfigException.class)
    public void invalid_config_throws() throws IOException, BadConfigException {
        try (final InputStream is = Objects.requireNonNull(getClass().getClassLoader()).getResourceAsStream("broken.conf")) {
            Config.parse(is);
        }
    }

    @Test
    public void valid_config_parses_correctly() throws IOException, ParseException {
        Config config = null;
        final Collection<InetNetwork> expectedAllowedIps = new HashSet<>(Arrays.asList(InetNetwork.parse("0.0.0.0/0"), InetNetwork.parse("::0/0")));
        try (final InputStream is = Objects.requireNonNull(getClass().getClassLoader()).getResourceAsStream("working.conf")) {
            config = Config.parse(is);
        } catch (final BadConfigException e) {
            fail("'working.conf' should never fail to parse");
        }
        assertNotNull("config cannot be null after parsing", config);
        assertTrue(
                "No applications should be excluded by default",
                config.getInterface().getExcludedApplications().isEmpty()
        );
        assertEquals("Test config has exactly one peer", 1, config.getPeers().size());
        assertEquals("Test config's allowed IPs are 0.0.0.0/0 and ::0/0", config.getPeers().get(0).getAllowedIps(), expectedAllowedIps);
        assertEquals("Test config has one DNS server", 1, config.getInterface().getDnsServers().size());
    }
}
