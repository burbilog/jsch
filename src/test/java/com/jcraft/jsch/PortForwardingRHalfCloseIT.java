package com.jcraft.jsch;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * TCP half-close through a remote port forwarding (ssh -R) must behave like OpenSSH: a FIN in one
 * direction is sent as SSH_MSG_CHANNEL_EOF and must not tear down the other direction.
 *
 * <pre>
 * client --TCP--> sshd:2222 ==forwarded-tcpip==> JSch --TCP--> target (in this JVM)
 * </pre>
 */
@Testcontainers
@Timeout(120)
public class PortForwardingRHalfCloseIT {

  private static final int RPORT = 2222;
  private static final int TIMEOUT_MS = 10_000;
  private static final Random RANDOM = new Random(42);

  @Container
  public GenericContainer<?> sshd = new GenericContainer<>(
      new ImageFromDockerfile().withFileFromClasspath("ssh_host_rsa_key", "docker/ssh_host_rsa_key")
          .withFileFromClasspath("ssh_host_rsa_key.pub", "docker/ssh_host_rsa_key.pub")
          .withFileFromClasspath("ssh_host_ecdsa256_key", "docker/ssh_host_ecdsa256_key")
          .withFileFromClasspath("ssh_host_ecdsa256_key.pub", "docker/ssh_host_ecdsa256_key.pub")
          .withFileFromClasspath("ssh_host_ecdsa384_key", "docker/ssh_host_ecdsa384_key")
          .withFileFromClasspath("ssh_host_ecdsa384_key.pub", "docker/ssh_host_ecdsa384_key.pub")
          .withFileFromClasspath("ssh_host_ecdsa521_key", "docker/ssh_host_ecdsa521_key")
          .withFileFromClasspath("ssh_host_ecdsa521_key.pub", "docker/ssh_host_ecdsa521_key.pub")
          .withFileFromClasspath("ssh_host_ed25519_key", "docker/ssh_host_ed25519_key")
          .withFileFromClasspath("ssh_host_ed25519_key.pub", "docker/ssh_host_ed25519_key.pub")
          .withFileFromClasspath("ssh_host_dsa_key", "docker/ssh_host_dsa_key")
          .withFileFromClasspath("ssh_host_dsa_key.pub", "docker/ssh_host_dsa_key.pub")
          .withFileFromClasspath("sshd_config", "docker/sshd_config")
          .withFileFromClasspath("authorized_keys", "docker/authorized_keys")
          .withFileFromClasspath("Dockerfile", "docker/Dockerfile"))
      .withCommand("-o", "GatewayPorts=yes").withExposedPorts(22, RPORT)
      .waitingFor(Wait.forListeningPorts(22));

  private final ExecutorService executor = Executors.newCachedThreadPool();
  private final byte[] request = random(64 * 1024);
  private final byte[] response = random(64 * 1024);
  private ServerSocket target;
  private Session session;
  private TrackingSocketFactory factory;

  @BeforeEach
  public void beforeEach() throws Exception {
    target = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
    target.setSoTimeout(TIMEOUT_MS);
    session = createSession();
    session.connect(TIMEOUT_MS);
    factory = new TrackingSocketFactory();
    session.setPortForwardingR("*", RPORT, "127.0.0.1", target.getLocalPort(), factory);
  }

  @AfterEach
  public void afterEach() throws Exception {
    executor.shutdownNow();
    if (session != null) {
      session.disconnect();
    }
    if (target != null) {
      target.close();
    }
  }

  /** Client sends a request and FIN, target replies after seeing EOF (e.g. HTTP/1.0, netcat). */
  @Test
  public void clientHalfClosesFirst() throws Exception {
    Future<byte[]> received = executor.submit(() -> {
      try (Socket s = accept()) {
        byte[] req = readToEof(s.getInputStream());
        s.getOutputStream().write(response);
        s.shutdownOutput();
        return req;
      }
    });

    try (Socket client = connectClient()) {
      client.getOutputStream().write(request);
      client.shutdownOutput();
      assertArrayEquals(response, readToEof(client.getInputStream()),
          "client must receive the full response after its own half-close");
    }
    assertArrayEquals(request, received.get(TIMEOUT_MS, TimeUnit.MILLISECONDS));
    assertForwardedSocketsClosed();
  }

  /** Target sends its data and FIN first, then still reads the client's data until EOF. */
  @Test
  public void targetHalfClosesFirst() throws Exception {
    Future<byte[]> received = executor.submit(() -> {
      try (Socket s = accept()) {
        s.getOutputStream().write(response);
        s.shutdownOutput();
        return readToEof(s.getInputStream());
      }
    });

    try (Socket client = connectClient()) {
      assertArrayEquals(response, readToEof(client.getInputStream()));
      client.getOutputStream().write(request);
      client.shutdownOutput();
    }
    assertArrayEquals(request, received.get(TIMEOUT_MS, TimeUnit.MILLISECONDS),
        "target must receive the client's data sent after the target's half-close");
    assertForwardedSocketsClosed();
  }

  /** Both sides send their data and FIN at the same time, then read. */
  @Test
  public void bothHalfCloseSimultaneously() throws Exception {
    Future<byte[]> received = executor.submit(() -> {
      try (Socket s = accept()) {
        s.getOutputStream().write(response);
        s.shutdownOutput();
        return readToEof(s.getInputStream());
      }
    });

    try (Socket client = connectClient()) {
      client.getOutputStream().write(request);
      client.shutdownOutput();
      assertArrayEquals(response, readToEof(client.getInputStream()));
    }
    assertArrayEquals(request, received.get(TIMEOUT_MS, TimeUnit.MILLISECONDS));
    assertForwardedSocketsClosed();
  }

  /** Payloads much larger than the SSH channel window in both directions. */
  @Test
  public void largeTransferAfterHalfClose() throws Exception {
    byte[] bigRequest = random(4 * 1024 * 1024);
    byte[] bigResponse = random(4 * 1024 * 1024);
    Future<byte[]> received = executor.submit(() -> {
      try (Socket s = accept()) {
        byte[] req = readToEof(s.getInputStream());
        s.getOutputStream().write(bigResponse);
        s.shutdownOutput();
        return req;
      }
    });

    try (Socket client = connectClient()) {
      client.getOutputStream().write(bigRequest);
      client.shutdownOutput();
      assertArrayEquals(bigResponse, readToEof(client.getInputStream()));
    }
    assertArrayEquals(bigRequest, received.get(TIMEOUT_MS, TimeUnit.MILLISECONDS));
    assertForwardedSocketsClosed();
  }

  /** Many half-closed connections in a row over the same SSH session. */
  @Test
  public void repeatedConnectionsInOneSession() throws Exception {
    for (int i = 0; i < 20; i++) {
      clientHalfClosesFirst();
    }
  }

  /** Key re-exchange between the client's half-close and the target's reply. */
  @Test
  public void rekeyWhileHalfClosed() throws Exception {
    byte[] bigResponse = random(1024 * 1024);
    CountDownLatch gotRequest = new CountDownLatch(1);
    CountDownLatch rekeyed = new CountDownLatch(1);
    Future<byte[]> received = executor.submit(() -> {
      try (Socket s = accept()) {
        byte[] req = readToEof(s.getInputStream());
        gotRequest.countDown();
        assertTrue(rekeyed.await(TIMEOUT_MS, TimeUnit.MILLISECONDS));
        s.getOutputStream().write(bigResponse);
        s.shutdownOutput();
        return req;
      }
    });

    try (Socket client = connectClient()) {
      client.getOutputStream().write(request);
      client.shutdownOutput();
      assertTrue(gotRequest.await(TIMEOUT_MS, TimeUnit.MILLISECONDS));
      session.rekey();
      rekeyed.countDown();
      assertArrayEquals(bigResponse, readToEof(client.getInputStream()));
    }
    assertArrayEquals(request, received.get(TIMEOUT_MS, TimeUnit.MILLISECONDS));
    assertForwardedSocketsClosed();
  }

  /** Disconnecting the session while a connection is half-closed releases both sockets. */
  @Test
  public void sessionDisconnectWhileHalfClosed() throws Exception {
    CountDownLatch gotRequest = new CountDownLatch(1);
    Future<IOException> targetError = executor.submit(() -> {
      try (Socket s = accept()) {
        readToEof(s.getInputStream());
        gotRequest.countDown();
        OutputStream out = s.getOutputStream();
        // keep writing until JSch closes its end of the connection
        return assertThrows(IOException.class, () -> {
          while (true) {
            out.write(response);
            LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(10));
          }
        });
      }
    });

    try (Socket client = connectClient()) {
      client.getOutputStream().write(request);
      client.shutdownOutput();
      assertTrue(gotRequest.await(TIMEOUT_MS, TimeUnit.MILLISECONDS));
      session.disconnect();
      readToEof(client.getInputStream()); // must end, not hang
    } catch (IOException e) {
      // connection reset is fine as well
    }
    targetError.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
    assertForwardedSocketsClosed();
  }

  /**
   * Disconnecting the session after the target has half-closed (the channel thread is no longer
   * reading) releases the forwarded socket and the client.
   */
  @Test
  public void sessionDisconnectAfterTargetHalfClose() throws Exception {
    Future<byte[]> received = executor.submit(() -> {
      try (Socket s = accept()) {
        s.getOutputStream().write(response);
        s.shutdownOutput();
        return readToEof(s.getInputStream()); // must end once JSch closes the socket
      }
    });

    try (Socket client = connectClient()) {
      assertArrayEquals(response, readToEof(client.getInputStream()));
      session.disconnect();
      client.getOutputStream().write(request); // may or may not fail, the channel is gone
      readToEof(client.getInputStream());
    } catch (IOException e) {
      // connection reset is fine as well
    }
    received.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
    assertForwardedSocketsClosed();
  }

  /** If shutdownOutput() throws IOException, fall back to closing the connection. */
  @Test
  public void shutdownOutputIOException() throws Exception {
    shutdownOutputFailure(new IOException("test"));
  }

  /** If shutdownOutput() is unsupported (e.g. some SSLSocket), close the connection. */
  @Test
  public void shutdownOutputUnsupported() throws Exception {
    shutdownOutputFailure(new UnsupportedOperationException("test"));
  }

  private void shutdownOutputFailure(Exception failure) throws Exception {
    session.delPortForwardingR(RPORT);
    factory = new FailingShutdownSocketFactory(failure);
    session.setPortForwardingR("*", RPORT, "127.0.0.1", target.getLocalPort(), factory);
    Future<byte[]> received = executor.submit(() -> {
      try (Socket s = accept()) {
        return readToEof(s.getInputStream());
      }
    });

    try (Socket client = connectClient()) {
      client.getOutputStream().write(request);
      client.shutdownOutput();
      readToEof(client.getInputStream()); // must end, not hang
    } catch (IOException e) {
      // connection reset is fine as well
    }
    assertArrayEquals(request, received.get(TIMEOUT_MS, TimeUnit.MILLISECONDS));
    assertForwardedSocketsClosed();
    assertTrue(session.isConnected());
  }

  /** Plain sockets, remembered so the test can check that JSch closes them. */
  private static class TrackingSocketFactory implements SocketFactory {
    final List<Socket> sockets = new CopyOnWriteArrayList<>();

    Socket newSocket(String host, int port) throws IOException {
      return new Socket(host, port);
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException {
      Socket s = newSocket(host, port);
      sockets.add(s);
      return s;
    }

    @Override
    public InputStream getInputStream(Socket socket) throws IOException {
      return socket.getInputStream();
    }

    @Override
    public OutputStream getOutputStream(Socket socket) throws IOException {
      return socket.getOutputStream();
    }
  }

  /** Sockets whose shutdownOutput() fails with the given exception. */
  private static class FailingShutdownSocketFactory extends TrackingSocketFactory {
    private final Exception failure;

    FailingShutdownSocketFactory(Exception failure) {
      this.failure = failure;
    }

    @Override
    Socket newSocket(String host, int port) throws IOException {
      return new Socket(host, port) {
        @Override
        public void shutdownOutput() throws IOException {
          if (failure instanceof IOException) {
            throw (IOException) failure;
          }
          throw (RuntimeException) failure;
        }
      };
    }
  }

  /** Waits until every socket JSch opened to the target has been closed by JSch. */
  private void assertForwardedSocketsClosed() throws Exception {
    assertFalse(factory.sockets.isEmpty(), "no forwarded connection was made");
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(TIMEOUT_MS);
    long open;
    do {
      open = factory.sockets.stream().filter(sock -> !sock.isClosed()).count();
      if (open == 0) {
        return;
      }
      Thread.sleep(20);
    } while (System.nanoTime() < deadline);
    assertEquals(0, open, "forwarded sockets left open by JSch");
  }

  private Socket accept() throws IOException {
    Socket s = target.accept();
    s.setSoTimeout(TIMEOUT_MS);
    return s;
  }

  private Socket connectClient() throws IOException {
    Socket s = new Socket();
    s.connect(new InetSocketAddress(sshd.getHost(), sshd.getMappedPort(RPORT)), TIMEOUT_MS);
    s.setSoTimeout(TIMEOUT_MS);
    return s;
  }

  private static byte[] readToEof(InputStream in) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] buf = new byte[8192];
    for (int n; (n = in.read(buf)) != -1;) {
      out.write(buf, 0, n);
    }
    return out.toByteArray();
  }

  private static byte[] random(int size) {
    byte[] b = new byte[size];
    RANDOM.nextBytes(b);
    return b;
  }

  private Session createSession() throws Exception {
    JSch ssh = new JSch();
    ssh.addIdentity(getResourceFile("docker/id_rsa"), getResourceFile("docker/id_rsa.pub"), null);
    List<String> lines =
        Files.readAllLines(Paths.get(getResourceFile("docker/ssh_host_rsa_key.pub")), UTF_8);
    String hostname = String.format(Locale.ROOT, "[%s]:%d", sshd.getHost(), sshd.getMappedPort(22));
    ssh.getHostKeyRepository().add(
        new HostKey(hostname, Base64.getDecoder().decode(lines.get(0).split("\\s+")[1])), null);
    Session s = ssh.getSession("root", sshd.getHost(), sshd.getMappedPort(22));
    s.setConfig("StrictHostKeyChecking", "yes");
    s.setConfig("PreferredAuthentications", "publickey");
    // bound waits inside JSch (e.g. for a key re-exchange) so a failure cannot hang the build
    s.setTimeout(TIMEOUT_MS);
    return s;
  }

  private String getResourceFile(String fileName) {
    return ResourceUtil.getResourceFile(getClass(), fileName);
  }
}
