/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.config;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.TXTRecord;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * 端到端验证 TXT 泛解析重连链路：
 * 超时 → resetResolution → 新时间戳前缀查询 → 拿到变更后的 TXT 地址。
 *
 * 用本地 UDP DNS 服务接收真实查询，验证：
 * 1) 发出的查询名把 '*' 替换成了实时 Unix 时间戳（每次重连都不同，绕开 DNS 缓存）；
 * 2) TXT 记录变更后，resetResolution 后重新查询能拿到新地址。
 */
public class TxtWildcardReconnectTest {
    private DatagramSocket dnsSocket;
    private Thread dnsThread;
    private final AtomicReference<String> txtValue = new AtomicReference<>("1.1.1.1:51820");
    private final List<String> queriedNames = new ArrayList<>();
    private volatile boolean running = true;

    @Before
    public void setUp() throws Exception {
        dnsSocket = new DatagramSocket(0);
        dnsSocket.setSoTimeout(2000);
        SrvTxtResolver.setDnsServers(new String[]{"127.0.0.1:" + dnsSocket.getLocalPort()});
        dnsThread = new Thread(this::dnsLoop);
        dnsThread.setDaemon(true);
        dnsThread.start();
    }

    @After
    public void tearDown() throws Exception {
        running = false;
        if (dnsSocket != null) dnsSocket.close();
        if (dnsThread != null) dnsThread.join(2000);
        SrvTxtResolver.setDnsServers(null);
    }

    private void dnsLoop() {
        while (running) {
            try {
                final byte[] buf = new byte[4096];
                final DatagramPacket req = new DatagramPacket(buf, buf.length);
                dnsSocket.receive(req);
                final Message query = new Message(req.getData());
                final Record question = query.getQuestion();
                final String qname = question.getName().toString();
                synchronized (queriedNames) {
                    queriedNames.add(qname);
                }

                // 全新 Message：只回显 ID 与 question，避免 clone header 导致 qdcount 重复。
                final Message resp = new Message();
                resp.getHeader().setID(query.getHeader().getID());
                resp.getHeader().setFlag(Flags.QR);
                resp.addRecord(question, Section.QUESTION);
                final TXTRecord txt = new TXTRecord(
                        Name.fromString(qname), DClass.IN, 60, txtValue.get());
                resp.addRecord(txt, Section.ANSWER);

                final byte[] out = resp.toWire();
                dnsSocket.send(new DatagramPacket(out, out.length, req.getAddress(), req.getPort()));
            } catch (final Exception e) {
                if (!running) break;
            }
        }
    }

    @Test
    public void timeout_reconnect_uses_fresh_prefix_and_fetches_new_txt() throws Exception {
        // 1) 首次解析：TXT = 1.1.1.1:51820，查询名应为 wg-<时间戳>.txt.test.
        final InetEndpoint ep = InetEndpoint.parse("wg-*.txt.test:0");
        assertTrue("首次 TXT 解析应成功", ep.getResolved().isPresent());

        // 2) 模拟服务端 TXT 变更
        txtValue.set("2.2.2.2:51821");

        // 3) 超时重连：resetResolution 后重新解析，必须用新时间戳前缀查到新地址。
        // 泛解析时间戳是秒级，睡 1.1 秒确保前缀不同。
        ep.resetResolution();
        Thread.sleep(1100);
        assertTrue("重连后 TXT 解析应成功", ep.getResolved().isPresent());
        assertEquals("应拿到变更后的新地址", "2.2.2.2", ep.getResolved().get().getHost());
        assertEquals(51821, ep.getResolved().get().getPort());

        // 4) 验证泛解析核心：两次查询名不同（时间戳前缀），且都不含 '*'
        synchronized (queriedNames) {
            assertTrue("应有至少两次 TXT 查询，实际=" + queriedNames, queriedNames.size() >= 2);
            final String first = queriedNames.get(0);
            final String last = queriedNames.get(queriedNames.size() - 1);
            assertFalse("查询名不应含 '*'", first.contains("*"));
            assertFalse("查询名不应含 '*'", last.contains("*"));
            assertFalse("两次重连查询名应不同（时间戳前缀绕过缓存）", first.equals(last));
        }
    }
}
