package org.yamcs.tctm.ccsds;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.yamcs.YConfiguration;
import org.yamcs.commanding.PreparedCommand;
import org.yamcs.events.EventProducerFactory;
import org.yamcs.protobuf.Commanding.CommandHistoryAttribute;
import org.yamcs.protobuf.Commanding.CommandId;
import org.yamcs.security.sdls.SdlsSecurityAssociation.VerificationStatusCode;
import org.yamcs.security.sdls.SecurityAssociationAes256Gcm128;
import org.yamcs.security.sdls.StandardAuthMask;
import org.yamcs.tctm.TcpTcDataLinkTest;
import org.yamcs.tctm.ccsds.Cop1Monitor.AlertType;
import org.yamcs.utils.TimeEncoding;
import org.yamcs.utils.ValueHelper;

public class Cop1TcPacketHandlerTest {

    Cop1UplinkPacketHandler<TcTransferFrame> fop1ph;

    ScheduledThreadPoolExecutor executor;
    static TcFrameFactory tcFrameFactory;
    MyMonitor monitor;
    int vcId = 0;
    TcTransferFrame adf0, adf1, adf2;
    static TcManagedParameters tcParams;
    Semaphore dataAvailable;

    @BeforeAll
    public static void beforeClass() {
        Map<String, Object> m = new HashMap<>();
        m.put("spacecraftId", 6);

        m.put("maxFrameLength", 1000);
        m.put("errorDetection", "NONE");
        Map<String, Object> vc0 = new HashMap<>();
        List<Map<String, Object>> l = new ArrayList<>();
        l.add(vc0);
        m.put("virtualChannels", l);
        vc0.put("vcId", 0);
        vc0.put("service", "PACKET");
        vc0.put("clcwStream", "clcw");

        tcParams = new TcManagedParameters(YConfiguration.wrap(m), null, null);
        tcFrameFactory = new TcFrameFactory(tcParams.getVcParams(0));
        TimeEncoding.setUp();
        EventProducerFactory.setMockup(false);

        // org.yamcs.LoggingUtils.enableLogging();
    }

    @BeforeEach
    public void init() {
        executor = new ScheduledThreadPoolExecutor(1);
        monitor = new MyMonitor();

        fop1ph = new Cop1UplinkPacketHandler("test", "test", tcParams.getVcParams(0), executor);
        fop1ph.addMonitor(monitor);
        fop1ph.setCommandHistoryPublisher(new TcpTcDataLinkTest.MyCmdHistPublisher(new Semaphore(0)));

        dataAvailable = new Semaphore(0);
        fop1ph.setDataAvailableSemaphore(dataAvailable);

        adf0 = tcFrameFactory.makeDataFrame(100, 0);
        adf1 = tcFrameFactory.makeDataFrame(101, 0);
        adf2 = tcFrameFactory.makeDataFrame(102, 0);
    }

    @AfterEach
    public void stop() {
        executor.shutdown();
    }

    @Test
    public void testInitWithVR_BCTimeout_tt0() throws Exception {
        fop1ph.setT1Initial(100);
        fop1ph.setTransmissionLimit(3);
        fop1ph.setTimeoutType(0);

        fop1ph.initiateADWithVR(3).get();
        verifyState(5);

        // the BC should be transmitted 3 times
        List<TcTransferFrame> l = getFrames(3, 1000);
        assertEquals(3, l.size());

        // after which an alert is sent
        assertTrue(monitor.alertSema.tryAcquire(1, 1, TimeUnit.SECONDS));
        assertEquals(AlertType.T1, monitor.alerts.get(0));
        // and state changed into 6
        verifyState(6);

        for (TcTransferFrame bcf : l) {
            assertTrue(bcf.isBypass());
            assertTrue(bcf.isCmdControl());
        }
    }

    @Test
    public void testInitWithVR_BCTimeout_tt1() throws Exception {
        fop1ph.setT1Initial(100);
        fop1ph.setTransmissionLimit(3);
        fop1ph.setTimeoutType(1);

        fop1ph.initiateADWithVR(3).get();
        verifyState(5);

        // the BC should be transmitted 3 times
        List<TcTransferFrame> l = getFrames(3, 1000);
        assertEquals(3, l.size());

        // after which an alert is sent
        assertTrue(monitor.alertSema.tryAcquire(1, 1, TimeUnit.SECONDS));
        assertEquals(AlertType.T1, monitor.alerts.get(0));
        // and state changed into 6
        verifyState(6);

        for (TcTransferFrame bcf : l) {
            assertTrue(bcf.isBypass());
            assertTrue(bcf.isCmdControl());
        }
    }

    @Test
    public void testInitWithCLCWCheck_Timeout_tt1() throws Exception {
        fop1ph.setT1Initial(100);
        fop1ph.setTransmissionLimit(3);
        fop1ph.setTimeoutType(1);

        fop1ph.initiateAD(true).get();
        verifyState(4);

        // after which an alert is sent
        assertTrue(monitor.suspendSema.tryAcquire(1, 1, TimeUnit.SECONDS));
        // and state changed into 6
        verifyState(6);
        assertEquals(4, monitor.suspendedState);
    }

    @Test
    public void testInitWithCLCWCheck_Timeout_tt0() throws Exception {
        fop1ph.setT1Initial(100);
        fop1ph.setTransmissionLimit(3);
        fop1ph.setTimeoutType(0);

        fop1ph.initiateAD(true).get();
        verifyState(4);

        // after which an alert is sent
        assertTrue(monitor.alertSema.tryAcquire(1, 1, TimeUnit.SECONDS));
        assertEquals(AlertType.T1, monitor.alerts.get(0));
        // and state changed into 6
        verifyState(6);
    }

    @Test
    public void testInitWithClwCheck() throws Exception {
        fop1ph.setTimeoutType(0);
        fop1ph.setVs(10);
        fop1ph.initiateAD(true, 100);

        verifyState(4);
        assertTrue(monitor.alertSema.tryAcquire(1, TimeUnit.SECONDS));
        assertEquals(AlertType.T1, monitor.alerts.get(0));
        verifyState(6);

        fop1ph.initiateAD(true);
        verifyState(4);
        fop1ph.onCLCW(getCLCW(false, false, false, 10));

        verifyState(1);
    }

    @Test
    public void testLockoutAndUnlock() throws Exception {
        fop1ph.setVs(10);
        fop1ph.initiateAD(false);
        fop1ph.onCLCW(getCLCW(true, false, false, 10));
        assertTrue(monitor.alertSema.tryAcquire(1, 1, TimeUnit.SECONDS));
        assertEquals(AlertType.LOCKOUT, monitor.alerts.get(0));

        fop1ph.initiateADWithUnlock();
        synchWithExecutor();
        assertEquals(5, monitor.state);
        fop1ph.onCLCW(getCLCW(false, false, false, 10));

        verifyState(1);
    }

    @Test
    public void testWaitWithoutRetransmit() throws Exception {
        fop1ph.setVs(10);
        fop1ph.initiateAD(false);
        fop1ph.onCLCW(getCLCW(false, true, false, 10));
        assertTrue(monitor.alertSema.tryAcquire(1, 1, TimeUnit.SECONDS));

        assertEquals(AlertType.CLCW, monitor.alerts.get(0));
        verifyState(6);

        fop1ph.initiateAD(false).get();
        sendTcInOneFrame(3);

        fop1ph.onCLCW(getCLCW(false, true, false, 10));
        assertTrue(monitor.alertSema.tryAcquire(1, 1, TimeUnit.SECONDS));
        assertEquals(AlertType.CLCW, monitor.alerts.get(1));
        verifyState(6);
    }

    @Test
    public void testWithTxLimit1() throws Exception {
        fop1ph.setVs(10);
        fop1ph.setTransmissionLimit(1);
        fop1ph.initiateAD(false).get();

        TcTransferFrame tf = sendTcInOneFrame(3);
        assertEquals(10, tf.getVcFrameSeq());

        fop1ph.onCLCW(getCLCW(false, false, true, 10));

        assertTrue(monitor.alertSema.tryAcquire(1, 1, TimeUnit.SECONDS));
        assertEquals(AlertType.LIMIT, monitor.alerts.get(0));
        verifyState(6);

    }

    @Test
    public void testInitWithVR_ADTimeout() throws Exception {
        fop1ph.setT1Initial(100);
        fop1ph.setTransmissionLimit(3);
        fop1ph.setTimeoutType(0);

        fop1ph.initiateADWithVR(3).get();
        TcTransferFrame tf = fop1ph.getFrame();
        assertNotNull(tf);
        assertTrue(tf.isBypass());
        assertTrue(tf.isCmdControl());

        // send the CLCW with the good nR
        fop1ph.onCLCW(getCLCW(false, false, false, 3));

        synchWithExecutor();
        assertEquals(1, monitor.state);

        sendTcInOneFrame(100);
        List<TcTransferFrame> l = getFrames(3, 1000);

        assertTrue(monitor.alertSema.tryAcquire(1, 1, TimeUnit.SECONDS));

        assertEquals(AlertType.T1, monitor.alerts.get(0));

        verifyState(6);

        assertEquals(2, l.size());
        for (int i = 0; i < 2; i++) {
            assertEquals(3, l.get(i).getVcFrameSeq());
        }

        fop1ph.terminateAD().get();
    }

    @Test
    public void test2frames() throws Exception {
        fop1ph.initiateADWithVR(3).get();
        // send the CLCW with the good nR
        fop1ph.onCLCW(getCLCW(false, false, false, 3));
        assertNotNull(fop1ph.getFrame());

        TcTransferFrame tf0 = sendTcInOneFrame(89);
        fop1ph.onCLCW(getCLCW(false, false, false, 4));

        TcTransferFrame tf1 = sendTcInOneFrame(90);
        fop1ph.onCLCW(getCLCW(false, false, false, 5));

        verifyState(1);
        assertEquals(3, tf0.getVcFrameSeq());
        assertEquals(4, tf1.getVcFrameSeq());

        assertEquals(89, tf0.getCommands().get(0).getCommandId().getSequenceNumber());
        assertEquals(90, tf1.getCommands().get(0).getCommandId().getSequenceNumber());

        fop1ph.terminateAD().get();
        verifyState(6);
    }

    @Test
    public void test2framesAckWithDelay() throws Exception {
        fop1ph.initiateADWithVR(3).get();
        // send the CLCW with the good nR
        fop1ph.onCLCW(getCLCW(false, false, false, 3));
        synchWithExecutor();

        assertNotNull(fop1ph.getFrame());

        TcTransferFrame tf0 = sendTcInOneFrame(89);
        TcTransferFrame tf1 = sendTcInOneFrame(90);

        fop1ph.onCLCW(getCLCW(false, false, false, 4));
        fop1ph.onCLCW(getCLCW(false, false, false, 5));

        verifyState(1);
        assertEquals(3, tf0.getVcFrameSeq());
        assertEquals(4, tf1.getVcFrameSeq());
    }

    @Test
    public void test2frames_OneAckMissing() throws Exception {
        fop1ph.initiateADWithVR(3).get();
        fop1ph.onCLCW(getCLCW(false, false, false, 3));

        assertNotNull(fop1ph.getFrame());

        TcTransferFrame tf0 = sendTcInOneFrame(89);
        TcTransferFrame tf1 = sendTcInOneFrame(90);

        fop1ph.onCLCW(getCLCW(false, false, false, 5));

        verifyState(1);
        assertEquals(3, tf0.getVcFrameSeq());
        assertEquals(4, tf1.getVcFrameSeq());
    }

    @Test
    public void test2frames_retx() throws Exception {
        fop1ph.initiateADWithVR(3).get();
        fop1ph.onCLCW(getCLCW(false, false, false, 3));
        synchWithExecutor();

        assertNotNull(fop1ph.getFrame());

        TcTransferFrame tf0 = sendTcInOneFrame(89);
        TcTransferFrame tf1 = sendTcInOneFrame(90);

        assertEquals(3, tf0.getVcFrameSeq());
        assertEquals(4, tf1.getVcFrameSeq());

        // ask for retransmit
        fop1ph.onCLCW(getCLCW(false, false, true, 3));

        verifyState(2);
        List<TcTransferFrame> l = getFrames(2, 1000);
        assertEquals(2, l.size());
        assertEquals(tf0, l.get(0));
        assertEquals(tf1, l.get(1));
    }

    @Test
    public void test2frames_retx_invl() throws Exception {
        fop1ph.initiateADWithVR(3).get();
        fop1ph.onCLCW(getCLCW(false, false, false, 3));
        synchWithExecutor();
        assertNotNull(fop1ph.getFrame());

        sendTcInOneFrame(89);
        sendTcInOneFrame(90);

        fop1ph.onCLCW(getCLCW(false, false, true, 3));
        synchWithExecutor();
        fop1ph.onCLCW(getCLCW(false, false, false, 3));

        verifyState(6);
        assertEquals(AlertType.SYNCH, monitor.alerts.get(0));
    }

    @Test
    public void test2frames_retr_timeout() throws Exception {
        fop1ph.setTimeoutType(0);
        fop1ph.setT1Initial(100);
        fop1ph.setTransmissionLimit(2);

        fop1ph.setVs(3);
        fop1ph.initiateAD(false).get();

        sendTcInOneFrame(89);
        sendTcInOneFrame(90);

        fop1ph.onCLCW(getCLCW(false, false, true, 3));
        List<TcTransferFrame> l = getFrames(2, 1000);
        assertEquals(2, l.size());

        fop1ph.onCLCW(getCLCW(false, false, true, 3));
        l = getFrames(2, 1000);
        assertEquals(0, l.size());

        assertTrue(monitor.alertSema.tryAcquire(1, 1, TimeUnit.SECONDS));
        verifyState(6);

        fop1ph.terminateAD().get();
    }

    @Test
    public void test2frames_timeout_retr() throws Exception {
        fop1ph.setTimeoutType(0);
        fop1ph.setT1Initial(100);
        fop1ph.setTransmissionLimit(2);

        fop1ph.setVs(3);
        fop1ph.initiateAD(false).get();

        verifyState(1);

        sendTcInOneFrame(89);
        sendTcInOneFrame(90);

        fop1ph.onCLCW(getCLCW(false, false, false, 3));
        List<TcTransferFrame> l = getFrames(2, 1000);
        assertEquals(2, l.size());

        fop1ph.onCLCW(getCLCW(false, false, true, 3));

        assertTrue(monitor.alertSema.tryAcquire(1, 1, TimeUnit.SECONDS));
        verifyState(6);

        fop1ph.terminateAD().get();
    }

    @Test
    public void test3frames_retx() throws Exception {
        fop1ph.setVs(255);
        fop1ph.setTransmissionLimit(2);
        fop1ph.initiateAD(false).get();
        verifyState(1);

        sendTcInOneFrame(89);
        sendTcInOneFrame(90);
        sendTcInOneFrame(91);

        fop1ph.onCLCW(getCLCW(false, false, true, 0));
        verifyState(2);
        List<TcTransferFrame> l = getFrames(5, 1000);

        assertEquals(2, l.size());
        assertEquals(0, l.get(0).getVcFrameSeq());
        assertEquals(1, l.get(1).getVcFrameSeq());
    }

    @Test
    public void test2frames_wait() throws Exception {
        fop1ph.setT1Initial(100);
        fop1ph.initiateADWithVR(3).get();
        fop1ph.onCLCW(getCLCW(false, false, false, 3));
        synchWithExecutor();

        assertNotNull(fop1ph.getFrame());

        sendTcInOneFrame(89);
        sendTcInOneFrame(90);

        // send retransmit with wait
        fop1ph.onCLCW(getCLCW(false, true, true, 3));
        verifyState(3);

        List<TcTransferFrame> l = getFrames(2, 1000);
        assertTrue(l.isEmpty());

        // retransmit with wait but ack one frame
        fop1ph.onCLCW(getCLCW(false, true, true, 4));
        verifyState(3);

        l = getFrames(2, 1000);
        assertTrue(l.isEmpty());

        // retransmit without wait
        fop1ph.onCLCW(getCLCW(false, false, true, 4));
        synchWithExecutor();

        verifyState(2);

        l = getFrames(1, 1000);

        assertEquals(1, l.size());
        assertEquals(4, l.get(0).getVcFrameSeq());
    }

    @Test
    public void testInvl_retx() throws Exception {
        fop1ph.setVs(3);
        fop1ph.initiateAD(false).get();

        sendTcInOneFrame(100);
        fop1ph.onCLCW(getCLCW(false, false, true, 4));

        verifyState(6);
        assertEquals(AlertType.SYNCH, monitor.alerts.get(0));
    }

    @Test
    public void testSuspendResume() throws Exception {
        fop1ph.setTimeoutType(1);
        fop1ph.setT1Initial(100);
        fop1ph.setVs(3);
        fop1ph.initiateAD(false).get();

        Fop1Exception e1 = null;
        // try to resume while not suspended
        try {
            fop1ph.resume().get();
        } catch (ExecutionException e) {
            e1 = (Fop1Exception) e.getCause();
        }
        assertNotNull(e1);
        sendTcInOneFrame(100);

        List<TcTransferFrame> l = getFrames(2, 1000);
        assertEquals(2, l.size());
        assertTrue(monitor.suspendSema.tryAcquire(1, 1, TimeUnit.SECONDS));

        verifyState(6);

        assertTrue(monitor.suspended);
        fop1ph.resume();
        fop1ph.onCLCW(getCLCW(false, false, false, 4));

        verifyState(1);
    }

    @Test
    public void testBrokenSync() throws Exception {
        fop1ph.setVs(3);
        fop1ph.initiateAD(false).get();

        sendTcInOneFrame(100);

        fop1ph.onCLCW(getCLCW(false, false, false, 5));
        verifyState(6);

        assertEquals(AlertType.NNR, monitor.alerts.get(0));
    }

    @Test
    public void testBDFrame() throws Exception {
        fop1ph.sendCommand(makeTc(true, 0, 100, 200));

        TcTransferFrame tf = fop1ph.getFrame();
        assertNotNull(tf);
        assertEquals(1, tf.getCommands().size());
        assertTrue(tf.isBypass());
    }

    @Test
    public void testInvalidReq() throws Exception {
        AtomicInteger errCount = new AtomicInteger();

        fop1ph.suspendState = 1;

        fop1ph.setVs(3).exceptionally(v -> {
            errCount.incrementAndGet();
            return null;
        });
        synchWithExecutor();
        fop1ph.suspendState = 0;

        fop1ph.setVs(3);
        fop1ph.initiateAD(false).get();
        synchWithExecutor();
        assertEquals(1, monitor.state);

        fop1ph.setVs(3).exceptionally(v -> {
            errCount.incrementAndGet();
            return null;
        });

        fop1ph.initiateADWithUnlock().exceptionally(v -> {
            errCount.incrementAndGet();
            return null;
        });

        fop1ph.initiateAD(false).exceptionally(v -> {
            errCount.incrementAndGet();
            return null;
        });

        fop1ph.initiateADWithVR(8).exceptionally(v -> {
            errCount.incrementAndGet();
            return null;
        });

        try {
            fop1ph.setWindowWidth(1000);
        } catch (Exception e) {
            errCount.incrementAndGet();
        }

        try {
            fop1ph.setTimeoutType(5);
        } catch (Exception e) {
            errCount.incrementAndGet();
        }

        try {
            fop1ph.initiateADWithVR(-10);
        } catch (Exception e) {
            errCount.incrementAndGet();
        }

        synchWithExecutor();
        assertEquals(1, monitor.state);

        fop1ph.setWindowWidth(1);

        synchWithExecutor();
        assertEquals(8, errCount.get());
    }

    @Test
    public void testT1RunsWhileFrameIsQueued() throws Exception {
        fop1ph.setTimeoutType(0);
        fop1ph.setT1Initial(100);
        fop1ph.setTransmissionLimit(2);
        fop1ph.setVs(3);
        fop1ph.initiateAD(false).get();
        verifyState(1);

        // the frame is not taken by the link for longer than T1, but the timer runs anyway
        fop1ph.sendCommand(makeTc(false, 100, 89, 800));
        Thread.sleep(500);
        assertEquals(2, fop1ph.getCop1Status().get().getTxCount());

        // once the link takes it, the frame is sent twice
        List<TcTransferFrame> l = getFrames(2, 1000);
        assertEquals(2, l.size());
        assertEquals(3, l.get(0).getVcFrameSeq());
        assertEquals(3, l.get(1).getVcFrameSeq());
        fop1ph.terminateAD().get();
    }

    @Test
    public void testT1OnTransmit() throws Exception {
        Map<String, Object> m = new HashMap<>();
        m.put("spacecraftId", 6);
        m.put("maxFrameLength", 1000);
        m.put("errorDetection", "NONE");
        Map<String, Object> vc0 = new HashMap<>();
        vc0.put("vcId", 0);
        vc0.put("service", "PACKET");
        vc0.put("clcwStream", "clcw");
        vc0.put("cop1T1OnTransmit", true);
        m.put("virtualChannels", List.of(vc0));
        var params = new TcManagedParameters(YConfiguration.wrap(m), null, null);

        fop1ph = new Cop1UplinkPacketHandler("test", "test", params.getVcParams(0), executor);
        fop1ph.addMonitor(monitor);
        fop1ph.setCommandHistoryPublisher(new TcpTcDataLinkTest.MyCmdHistPublisher(new Semaphore(0)));
        fop1ph.setDataAvailableSemaphore(dataAvailable);

        fop1ph.setTimeoutType(0);
        fop1ph.setT1Initial(100);
        fop1ph.setTransmissionLimit(2);
        fop1ph.setVs(3);
        fop1ph.initiateAD(false).get();
        verifyState(1);

        // the frame waits for the link (e.g. for an uplink window) much longer than T1
        fop1ph.sendCommand(makeTc(false, 100, 89, 800));
        Thread.sleep(500);
        assertEquals(0, monitor.alertSema.availablePermits());
        verifyState(1);
        assertEquals(1, fop1ph.getCop1Status().get().getTxCount());

        // the timer starts when the link takes the frame
        TcTransferFrame tf = fop1ph.getFrame();
        assertNotNull(tf);
        assertEquals(3, tf.getVcFrameSeq());

        // no CLCW: after T1 the frame is retransmitted once more
        List<TcTransferFrame> l = getFrames(1, 1000);
        assertEquals(1, l.size());
        assertEquals(3, l.get(0).getVcFrameSeq());

        // acknowledged, back to normal
        fop1ph.onCLCW(getCLCW(false, false, false, 4));
        verifyState(1);
        assertEquals(0, monitor.alertSema.availablePermits());
        fop1ph.terminateAD().get();
    }

    @Test
    public void testT1OnTransmitUnlockIsNotRetransmittedByTheTimerOfThePurgedFrames() throws Exception {
        Map<String, Object> m = new HashMap<>();
        m.put("spacecraftId", 6);
        m.put("maxFrameLength", 1000);
        m.put("errorDetection", "NONE");
        Map<String, Object> vc0 = new HashMap<>();
        vc0.put("vcId", 0);
        vc0.put("service", "PACKET");
        vc0.put("clcwStream", "clcw");
        vc0.put("cop1T1OnTransmit", true);
        m.put("virtualChannels", List.of(vc0));
        var params = new TcManagedParameters(YConfiguration.wrap(m), null, null);

        fop1ph = new Cop1UplinkPacketHandler("test", "test", params.getVcParams(0), executor);
        fop1ph.addMonitor(monitor);
        fop1ph.setCommandHistoryPublisher(new TcpTcDataLinkTest.MyCmdHistPublisher(new Semaphore(0)));
        fop1ph.setDataAvailableSemaphore(dataAvailable);
        fop1ph.setTimeoutType(0);
        fop1ph.setT1Initial(300);
        fop1ph.setTransmissionLimit(3);
        fop1ph.setVs(3);
        fop1ph.initiateAD(false).get();

        // an AD frame goes out (its T1 starts), then FARM-1 reports lockout
        fop1ph.sendCommand(makeTc(false, 100, 89, 800));
        synchWithExecutor();
        assertNotNull(fop1ph.getFrame());
        fop1ph.onCLCW(getCLCW(true, false, false, 3));
        assertTrue(monitor.alertSema.tryAcquire(1, 1, TimeUnit.SECONDS));
        verifyState(6);

        // Unlock, which waits for the link (uplink window) longer than the AD frame's T1 had left
        fop1ph.initiateADWithUnlock().get();
        Thread.sleep(500);
        TcTransferFrame unlock = fop1ph.getFrame();
        assertNotNull(unlock);
        assertTrue(unlock.isCmdControl());
        synchWithExecutor();
        // no second Unlock queued right away
        assertNull(fop1ph.getFrame());
        assertEquals(1, fop1ph.getCop1Status().get().getTxCount());

        // the Unlock's own T1 still works: no CLCW, retransmitted after T1
        Thread.sleep(500);
        TcTransferFrame retx = fop1ph.getFrame();
        assertNotNull(retx);
        assertTrue(retx.isCmdControl());
        fop1ph.terminateAD().get();
    }

    @Test
    public void testTcQueuedWhileInitialisingIsSentAfterClcw() throws Exception {
        fop1ph.setTimeoutType(0);
        fop1ph.setVs(3);
        fop1ph.initiateAD(true);
        verifyState(4);

        // the TC waits in the wait queue while COP-1 waits for the first CLCW
        PreparedCommand pc = makeTc(false, 100, 89, 100);
        fop1ph.sendCommand(pc);
        synchWithExecutor();

        fop1ph.onCLCW(getCLCW(false, false, false, 3));
        verifyState(1);

        // it goes out without waiting for another TC
        List<TcTransferFrame> l = getFrames(1, 1000);
        assertEquals(1, l.size());
        assertEquals(pc, l.get(0).getCommands().get(0));
        assertEquals(3, l.get(0).getVcFrameSeq());
    }

    @Test
    public void testTcQueuedWhileInitialisingWithVrIsSentAfterClcw() throws Exception {
        fop1ph.setTimeoutType(0);
        fop1ph.initiateADWithVR(3).get();
        verifyState(5);
        TcTransferFrame bcf = fop1ph.getFrame();
        assertNotNull(bcf);
        assertTrue(bcf.isCmdControl());

        PreparedCommand pc = makeTc(false, 100, 89, 100);
        fop1ph.sendCommand(pc);
        synchWithExecutor();

        fop1ph.onCLCW(getCLCW(false, false, false, 3));
        verifyState(1);

        List<TcTransferFrame> l = getFrames(1, 1000);
        assertEquals(1, l.size());
        assertEquals(pc, l.get(0).getCommands().get(0));
    }

    @Test
    public void testSdlsRetransmissionEncryptsOriginalData() throws Exception {
        byte[] key = new byte[32];
        new java.util.Random(1).nextBytes(key);
        short spi = 1;

        Map<String, Object> m = new HashMap<>();
        m.put("spacecraftId", 6);
        m.put("maxFrameLength", 1000);
        m.put("errorDetection", "NONE");
        Map<String, Object> vc0 = new HashMap<>();
        vc0.put("vcId", 0);
        vc0.put("service", "PACKET");
        vc0.put("clcwStream", "clcw");
        m.put("virtualChannels", List.of(vc0));
        var params = new TcManagedParameters(YConfiguration.wrap(m), null, null);
        // equivalent to an "encryption" entry, without a Yamcs instance for the memento
        params.sdlsSecurityAssociations.put(spi,
                new UplinkManagedParameters.SdlsInfo(new SecurityAssociationAes256Gcm128(key, spi, 10, false), null));
        params.getVcParams(0).encryptionSpi = spi;

        fop1ph = new Cop1UplinkPacketHandler("test", "test", params.getVcParams(0), executor);
        fop1ph.addMonitor(monitor);
        fop1ph.setCommandHistoryPublisher(new TcpTcDataLinkTest.MyCmdHistPublisher(new Semaphore(0)));
        fop1ph.setDataAvailableSemaphore(dataAvailable);
        fop1ph.setTimeoutType(0);
        fop1ph.setT1Initial(100);
        fop1ph.setTransmissionLimit(3);
        fop1ph.setVs(3);
        fop1ph.initiateAD(false).get();
        verifyState(1);

        PreparedCommand pc = makeTc(false, 100, 89, 50);
        byte[] binary = new byte[50];
        Arrays.fill(binary, (byte) 0x41);
        pc.setBinary(binary);
        fop1ph.sendCommand(pc);

        // first transmission, then (no CLCW) the T1 retransmission of the same frame
        List<TcTransferFrame> l = new ArrayList<>();
        List<byte[]> sent = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            List<TcTransferFrame> f = getFrames(1, 1000);
            assertEquals(1, f.size());
            l.add(f.get(0));
            sent.add(f.get(0).getData().clone());
        }
        assertEquals(l.get(0).getVcFrameSeq(), l.get(1).getVcFrameSeq());

        byte[][] ivs = new byte[2][];
        for (int i = 0; i < 2; i++) {
            TcTransferFrame tf = l.get(i);
            var sa = new SecurityAssociationAes256Gcm128(key, spi, 10, false);
            byte[] buf = sent.get(i);
            int secHeaderStart = tf.getDataStart() - sa.getHeaderSize();
            ivs[i] = Arrays.copyOfRange(buf, secHeaderStart + 2, secHeaderStart + sa.getHeaderSize());
            var status = sa.processSecurity(buf, 0, secHeaderStart, tf.getDataEnd() + sa.getTrailerSize(),
                    StandardAuthMask.TC(false, sa.securityHdrAuthMask()));
            assertEquals(VerificationStatusCode.NoFailure, status);
            // the decrypted data field starts with the command
            assertArrayEquals(binary, Arrays.copyOfRange(buf, tf.getDataStart(), tf.getDataStart() + binary.length));
        }
        // and each transmission has its own IV
        assertNotEquals(Arrays.toString(ivs[0]), Arrays.toString(ivs[1]));
        fop1ph.terminateAD().get();
    }

    private void verifyState(int state) throws Exception {
        synchWithExecutor();
        assertEquals(state, monitor.state);
    }

    // execute an empty task in order to make sure the executor has finished executing
    // whatever it was doing when this method is called
    private void synchWithExecutor() throws Exception {
        executor.submit(() -> {
        }).get();
    }

    class MyDownstream {
        boolean autoAckBC = true;
        boolean autoAckAD = true;
        boolean autoAckBD = true;
        List<TcTransferFrame> bcList = new ArrayList<>();
        List<TcTransferFrame> bdList = new ArrayList<>();
        List<TcTransferFrame> adList = new ArrayList<>();
        Semaphore bcSema = new Semaphore(0);
        Semaphore bdSema = new Semaphore(0);
        Semaphore adSema = new Semaphore(0);
        CompletableFuture<Void> bcFuture, adFuture, bdFuture;

        public CompletableFuture<Void> transmitBC(TcTransferFrame frame) {
            bcList.add(frame);
            bcFuture = new CompletableFuture<>();
            bcSema.release();
            if (autoAckBC) {
                bcFuture.complete(null);
            }
            return bcFuture;
        }

        public CompletableFuture<Void> transmitAD(TcTransferFrame frame) {
            adList.add(frame);
            adFuture = new CompletableFuture<>();
            adSema.release();
            if (autoAckAD) {
                adFuture.complete(null);
            }
            return adFuture;
        }

        public CompletableFuture<Void> transmitBD(TcTransferFrame frame) {
            bdList.add(frame);
            bdFuture = new CompletableFuture<>();
            bdSema.release();
            if (autoAckBD) {
                bdFuture.complete(null);
            }
            return bdFuture;
        }

    }

    private TcTransferFrame sendTcInOneFrame(int seqNum) throws Exception {
        PreparedCommand pc = makeTc(false, 100, seqNum, 800);
        fop1ph.sendCommand(pc);
        synchWithExecutor();
        TcTransferFrame tf = fop1ph.getFrame();
        assertNotNull(tf);
        assertEquals(pc, tf.getCommands().get(0));
        return tf;
    }

    int getCLCW(boolean lockout, boolean wait, boolean retransmit, int nR) {
        return (1 << 24) + (vcId << 18) + (bti(lockout) << 13) + (bti(wait) << 12) + (bti(retransmit) << 11) + nR;
    }

    private static int bti(boolean x) {
        return x ? 1 : 0;
    }

    class MyMonitor implements Cop1Monitor {
        boolean suspended;
        int state;
        int suspendedState;
        List<AlertType> alerts = new ArrayList<>();
        Semaphore alertSema = new Semaphore(0);
        Semaphore suspendSema = new Semaphore(0);

        @Override
        public void suspended(int suspendedState) {
            this.suspended = true;
            this.suspendedState = suspendedState;
            suspendSema.release();
        }

        @Override
        public void alert(AlertType alert) {
            alerts.add(alert);
            alertSema.release();
            // System.out.println("MONITOR: alert: " + alert);
        }

        @Override
        public void stateChanged(int oldState, int newState) {
            // System.out.println("MONITOR: Sate changed, new state: " + newState);
            this.state = newState;
        }

        @Override
        public void disabled() {
        }
    }

    private PreparedCommand makeTc(boolean bypass, long t, int seqNum, int length) {
        CommandId id = CommandId.newBuilder().setOrigin("test").setGenerationTime(t).setSequenceNumber(seqNum).build();
        PreparedCommand pc = new PreparedCommand(id);
        if (bypass) {
            pc.addAttribute(CommandHistoryAttribute.newBuilder().setName(Cop1UplinkPacketHandler.OPTION_BYPASS.getId())
                    .setValue(ValueHelper.newValue(true)).build());
        }
        pc.setBinary(new byte[length]);

        return pc;
    }

    private List<TcTransferFrame> getFrames(int n, long maxTime) throws InterruptedException {
        List<TcTransferFrame> l = new ArrayList<>();
        int i = 0;
        long t0 = System.currentTimeMillis();
        while (i < n) {
            TcTransferFrame tf = fop1ph.getFrame();
            if (tf != null) {
                l.add(tf);
                i++;
            } else {
                if (System.currentTimeMillis() - t0 > maxTime) {
                    break;
                }
                dataAvailable.tryAcquire(maxTime, TimeUnit.MILLISECONDS);
            }
        }
        return l;
    }

}