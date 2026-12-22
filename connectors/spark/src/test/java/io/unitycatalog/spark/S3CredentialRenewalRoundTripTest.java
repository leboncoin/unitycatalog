package io.unitycatalog.spark;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.unitycatalog.spark.auth.catalog.UCTokenProvider;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.hadoop.conf.Configuration;
import org.apache.spark.sql.connector.catalog.Identifier;
import org.apache.spark.sql.connector.catalog.Table;
import org.apache.spark.sql.connector.catalog.V1Table;
import org.apache.spark.sql.util.CaseInsensitiveStringMap;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import software.amazon.awssdk.auth.credentials.AwsSessionCredentials;

/**
 * Check that an executor can renew S3 credentials with only the auth options that the driver wrote
 * into the table's Hadoop properties.
 */
public class S3CredentialRenewalRoundTripTest {

  private static final String TOKEN_PATH = "/oidc/v1/token";
  private static final String UC_PATH = "/api/2.1/unity-catalog";

  @TempDir Path tempDir;

  private HttpServer server;
  private String serverUrl;
  private final List<Request> requests = new ArrayList<>();
  private final AtomicInteger vendCount = new AtomicInteger();
  private volatile boolean readOnlyPrincipal = false;

  @BeforeEach
  public void setUp() throws IOException {
    S3VendedCredentialsProvider.clearCache();
    UCSingleCatalog.LOAD_DELTA_CATALOG().set(false);
    server = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
    server.createContext("/", this::handle);
    server.start();
    serverUrl = "http://localhost:" + server.getAddress().getPort();
  }

  @AfterEach
  public void tearDown() {
    server.stop(0);
    UCSingleCatalog.LOAD_DELTA_CATALOG().set(true);
  }

  @Test
  public void renewsWithOidcAuth() throws Exception {
    Path tokenFile = tempDir.resolve("token");
    Files.write(tokenFile, "subject-token".getBytes(StandardCharsets.UTF_8));
    Map<String, String> options = new HashMap<>();
    options.put("auth.type", "oidc");
    options.put("auth.oidc.uri", serverUrl + TOKEN_PATH);
    options.put("auth.oidc.clientId", "client-id");
    options.put("auth.oidc.tokenFilePath", tokenFile.toString());

    AwsSessionCredentials renewed = renewOnExecutor(options);

    assertThat(renewed.accessKeyId()).isEqualTo("access-key-2");
    assertThat(lastRequestTo(TOKEN_PATH).body).contains("client_id=client-id");
    assertThat(lastRequestTo(UC_PATH + "/temporary-table-credentials").authorization)
        .isEqualTo("Bearer uc-token");
  }

  @Test
  public void renewsWithOAuthAuth() throws Exception {
    Map<String, String> options = new HashMap<>();
    options.put("auth.type", "oauth");
    options.put("auth.oauth.uri", serverUrl + TOKEN_PATH);
    options.put("auth.oauth.clientId", "client-id");
    options.put("auth.oauth.clientSecret", "client-secret");

    AwsSessionCredentials renewed = renewOnExecutor(options);

    assertThat(renewed.accessKeyId()).isEqualTo("access-key-2");
    String basic =
        Base64.getEncoder()
            .encodeToString("client-id:client-secret".getBytes(StandardCharsets.UTF_8));
    assertThat(lastRequestTo(TOKEN_PATH).authorization).isEqualTo("Basic " + basic);
    assertThat(lastRequestTo(UC_PATH + "/temporary-table-credentials").authorization)
        .isEqualTo("Bearer uc-token");
  }

  @Test
  public void renewsWithACustomTokenProvider() throws Exception {
    Map<String, String> options = new HashMap<>();
    options.put("auth.type", RecordingTokenProvider.class.getName());
    options.put("auth.customKey", "custom-value");

    AwsSessionCredentials renewed = renewOnExecutor(options);

    assertThat(renewed.accessKeyId()).isEqualTo("access-key-2");
    assertThat(RecordingTokenProvider.lastCustomValue).isEqualTo("custom-value");
    assertThat(lastRequestTo(UC_PATH + "/temporary-table-credentials").authorization)
        .isEqualTo("Bearer custom-token");
  }

  @Test
  public void renewsWithTheOperationTheDriverWasGranted() throws Exception {
    // A principal with SELECT only: UC refuses READ_WRITE, so the driver falls back to READ.
    readOnlyPrincipal = true;
    Map<String, String> options = new HashMap<>();
    options.put("auth.type", "oauth");
    options.put("auth.oauth.uri", serverUrl + TOKEN_PATH);
    options.put("auth.oauth.clientId", "client-id");
    options.put("auth.oauth.clientSecret", "client-secret");

    AwsSessionCredentials renewed = renewOnExecutor(options);

    assertThat(renewed.accessKeyId()).isEqualTo("access-key-2");
    assertThat(lastRequestTo(UC_PATH + "/temporary-table-credentials").body)
        .contains("\"operation\":\"READ\"");
  }

  @Test
  public void keepsTheCaseOfTheAuthKeysInTheTableProperties() {
    Map<String, String> options = new HashMap<>();
    options.put("auth.type", "oauth");
    options.put("auth.oauth.uri", serverUrl + TOKEN_PATH);
    options.put("auth.oauth.clientId", "client-id");
    options.put("auth.oauth.clientSecret", "client-secret");

    // The plan and the Spark UI show these keys, so they must match the documented names.
    assertThat(tableProperties(options))
        .containsEntry("fs.s3a.uc.auth.oauth.clientId", "client-id")
        .containsEntry("fs.s3a.uc.auth.oauth.clientSecret", "client-secret");
  }

  /**
   * Load the table on the driver, copy its storage properties into a new Hadoop configuration as an
   * executor sees them, then resolve credentials there.
   */
  private AwsSessionCredentials renewOnExecutor(Map<String, String> authOptions) {
    Configuration conf = new Configuration(false);
    tableProperties(authOptions).forEach(conf::set);
    assertThat(vendCount.get()).isEqualTo(1);
    // The bootstrap credential expires within the default lead time, so this call must re-vend.
    S3VendedCredentialsProvider provider =
        new S3VendedCredentialsProvider(URI.create("s3://bucket/tbl"), conf);
    return (AwsSessionCredentials) provider.resolveCredentials();
  }

  /** Return the storage properties of the table that the driver loads with these options. */
  private Map<String, String> tableProperties(Map<String, String> authOptions) {
    Map<String, String> options = new HashMap<>(authOptions);
    options.put("uri", serverUrl);
    UCSingleCatalog catalog = new UCSingleCatalog();
    catalog.initialize("main", new CaseInsensitiveStringMap(options));

    Table table = catalog.loadTable(Identifier.of(new String[] {"sch"}, "tbl"));

    return scala.collection.JavaConverters.mapAsJavaMap(
        ((V1Table) table).v1Table().storage().properties());
  }

  private void handle(HttpExchange exchange) throws IOException {
    String path = exchange.getRequestURI().getPath();
    String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
    synchronized (requests) {
      requests.add(new Request(path, exchange.getRequestHeaders().getFirst("Authorization"), body));
    }
    String response;
    if (path.equals(TOKEN_PATH)) {
      response = "{\"access_token\":\"uc-token\",\"expires_in\":3600}";
    } else if (path.equals(UC_PATH + "/tables/main.sch.tbl")) {
      response =
          "{\"name\":\"tbl\",\"catalog_name\":\"main\",\"schema_name\":\"sch\","
              + "\"table_type\":\"EXTERNAL\",\"data_source_format\":\"PARQUET\","
              + "\"columns\":[{\"name\":\"i\",\"type_text\":\"int\",\"type_name\":\"INT\","
              + "\"position\":0,\"nullable\":true,\"comment\":\"c\"}],"
              + "\"storage_location\":\"s3://bucket/tbl\",\"table_id\":\"table-1\","
              + "\"properties\":{},\"created_at\":0}";
    } else if (path.equals(UC_PATH + "/temporary-table-credentials")) {
      if (readOnlyPrincipal && body.contains("READ_WRITE")) {
        byte[] denied = "{\"error_code\":\"PERMISSION_DENIED\"}".getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(403, denied.length);
        try (OutputStream out = exchange.getResponseBody()) {
          out.write(denied);
        }
        return;
      }
      int n = vendCount.incrementAndGet();
      long expiration = Instant.now().toEpochMilli() + 5_000L;
      response =
          "{\"aws_temp_credentials\":{\"access_key_id\":\"access-key-"
              + n
              + "\",\"secret_access_key\":\"secret-key\",\"session_token\":\"session-token\"},"
              + "\"expiration_time\":"
              + expiration
              + "}";
    } else {
      exchange.sendResponseHeaders(404, -1);
      exchange.close();
      return;
    }
    byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().set("Content-Type", "application/json");
    exchange.sendResponseHeaders(200, bytes.length);
    try (OutputStream out = exchange.getResponseBody()) {
      out.write(bytes);
    }
  }

  private Request lastRequestTo(String path) {
    synchronized (requests) {
      for (int i = requests.size() - 1; i >= 0; i--) {
        if (requests.get(i).path.equals(path)) {
          return requests.get(i);
        }
      }
    }
    throw new IllegalStateException("No request to " + path);
  }

  /** Public so {@code Class.forName(...).getDeclaredConstructor().newInstance()} can reach it. */
  public static class RecordingTokenProvider implements UCTokenProvider {
    static volatile String lastCustomValue;

    @Override
    public void initialize(Map<String, String> configs) {
      lastCustomValue = configs.get("customKey");
    }

    @Override
    public String accessToken() {
      return "custom-token";
    }
  }

  private static final class Request {
    private final String path;
    private final String authorization;
    private final String body;

    Request(String path, String authorization, String body) {
      this.path = path;
      this.authorization = authorization;
      this.body = body;
    }
  }
}
