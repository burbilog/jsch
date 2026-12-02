package com.jcraft.jsch;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.Socket;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/** eof_remote() runs on the session reader thread and must never block it. */
public class ChannelForwardedTCPIPHalfCloseTest {

  private static final Duration LIMIT = Duration.ofSeconds(5);

  /** Socket whose shutdownOutput() is counted and optionally fails. */
  private static class TestSocket extends Socket {
    final AtomicInteger shutdowns = new AtomicInteger();
    final Exception failure;

    TestSocket(Exception failure) {
      this.failure = failure;
    }

    @Override
    public void shutdownOutput() throws IOException {
      shutdowns.incrementAndGet();
      if (failure instanceof IOException) {
        throw (IOException) failure;
      }
      if (failure != null) {
        throw (RuntimeException) failure;
      }
    }
  }

  @Test
  public void eofRemoteHalfClosesOnce() throws Exception {
    ChannelForwardedTCPIP channel = new ChannelForwardedTCPIP();
    TestSocket socket = new TestSocket(null);
    channel.socket = socket;

    channel.eof_remote();
    channel.eof_remote(); // duplicate SSH_MSG_CHANNEL_EOF

    assertEquals(1, socket.shutdowns.get());
    assertFalse(socket.isClosed(), "socket must stay open until local EOF");
  }

  @Test
  public void eofRemoteDoesNotNeedChannelMonitor() throws Exception {
    eofRemoteWhileMonitorHeld(new TestSocket(null));
  }

  @Test
  public void eofRemoteIOExceptionDoesNotNeedChannelMonitor() throws Exception {
    TestSocket socket = new TestSocket(new IOException("test"));
    eofRemoteWhileMonitorHeld(socket);
    assertTrue(socket.isClosed());
  }

  @Test
  public void eofRemoteUnsupportedDoesNotNeedChannelMonitor() throws Exception {
    TestSocket socket = new TestSocket(new UnsupportedOperationException("test"));
    eofRemoteWhileMonitorHeld(socket);
    assertTrue(socket.isClosed());
  }

  /**
   * Another thread holds the channel monitor, as the channel thread does inside Session.write()
   * while a key re-exchange is in progress; eof_remote() must still return.
   */
  private void eofRemoteWhileMonitorHeld(TestSocket socket) throws Exception {
    ChannelForwardedTCPIP channel = new ChannelForwardedTCPIP();
    channel.socket = socket;
    CountDownLatch held = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    Thread holder = new Thread(() -> {
      synchronized (channel) {
        held.countDown();
        try {
          release.await();
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
        }
      }
    });
    holder.setDaemon(true);
    holder.start();
    try {
      assertTrue(held.await(LIMIT.toMillis(), TimeUnit.MILLISECONDS));
      assertTimeoutPreemptively(LIMIT, channel::eof_remote);
      assertEquals(1, socket.shutdowns.get());
    } finally {
      release.countDown();
      holder.join(LIMIT.toMillis());
    }
  }
}
