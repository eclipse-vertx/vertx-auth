package io.vertx.tests;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.auth.User;
import io.vertx.ext.auth.authentication.AuthenticationProvider;
import io.vertx.ext.auth.authentication.Credentials;
import io.vertx.ext.auth.authentication.UsernamePasswordCredentials;
import io.vertx.ext.auth.authorization.AuthorizationProvider;
import io.vertx.ext.auth.authorization.PermissionBasedAuthorization;
import io.vertx.ext.auth.authorization.RoleBasedAuthorization;
import io.vertx.ext.auth.sqlclient.SqlAuthentication;
import io.vertx.ext.auth.sqlclient.SqlAuthenticationOptions;
import io.vertx.ext.auth.sqlclient.SqlAuthorization;
import io.vertx.ext.unit.Async;
import io.vertx.ext.unit.TestContext;
import io.vertx.ext.unit.junit.RunTestOnContext;
import io.vertx.ext.unit.junit.VertxUnitRunner;
import io.vertx.mysqlclient.MySQLBuilder;
import io.vertx.mysqlclient.MySQLConnectOptions;
import io.vertx.sqlclient.Pool;
import io.vertx.sqlclient.PoolOptions;
import org.junit.*;
import org.junit.runner.RunWith;
import org.testcontainers.containers.BindMode;
import org.testcontainers.containers.GenericContainer;

@RunWith(VertxUnitRunner.class)
public class MySQLTest {

  @ClassRule
  public static final GenericContainer<?> container = new GenericContainer<>("mysql:5.7")
    .withEnv("MYSQL_USER", "mysql")
    .withEnv("MYSQL_PASSWORD", "password")
    .withEnv("MYSQL_ROOT_PASSWORD", "password")
    .withEnv("MYSQL_DATABASE", "testschema")
    .withExposedPorts(3306)
    .withClasspathResourceMapping("mysql-auth-ddl-test.sql", "/docker-entrypoint-initdb.d/init.sql", BindMode.READ_ONLY);

  @Rule
  public final RunTestOnContext rule = new RunTestOnContext();

  private Pool mysql;

  @Before
  public void before() {
    // Create the client pool
    mysql = MySQLBuilder.pool()
      .with(new PoolOptions()
      .setMaxSize(5))
      .connectingTo(new MySQLConnectOptions()
        .setPort(container.getMappedPort(3306))
        .setHost(container.getHost())
        .setDatabase("testschema")
        .setUser("mysql")
        .setPassword("password"))
      .using(rule.vertx())
      .build();
  }

  @After
  public void after() {
    mysql.close();
  }

  @Test
  public void testAuthenticate(TestContext should) {
    final Async test = should.async();

    AuthenticationProvider authn = SqlAuthentication.create(mysql);

    Credentials authInfo = new UsernamePasswordCredentials("lopus", "secret");

    authn.authenticate(authInfo)
      .onComplete(authenticate -> {
        should.assertTrue(authenticate.succeeded());
        should.assertNotNull(authenticate.result());
        should.assertEquals("lopus", authenticate.result().principal().getString("username"));
        test.complete();
      });
  }

  @Test
  public void testAuthenticateBadPassword(TestContext should) {
    final Async test = should.async();

    AuthenticationProvider authn = SqlAuthentication.create(mysql);

    Credentials authInfo = new UsernamePasswordCredentials("lopus", "s3cr3t");

    authn.authenticate(authInfo)
      .onComplete(authenticate -> {
        should.assertTrue(authenticate.failed());
        should.assertNull(authenticate.result());
        should.assertEquals("Invalid username/password", authenticate.cause().getMessage());
        test.complete();
      });
  }

  @Test
  public void testAuthenticateBadUser(TestContext should) {
    final Async test = should.async();

    AuthenticationProvider authn = SqlAuthentication.create(mysql);

    Credentials authInfo = new UsernamePasswordCredentials("lopes", "s3cr3t");

    authn.authenticate(authInfo)
      .onComplete(authenticate -> {
        should.assertTrue(authenticate.failed());
        should.assertNull(authenticate.result());
        should.assertEquals("Invalid username/password", authenticate.cause().getMessage());
        test.complete();
      });
  }

  @Test
  public void testAuthenticateWithPrincipalMapper(TestContext should) {
    final Async test = should.async();

    AuthenticationProvider authn = SqlAuthentication.create(mysql,
      new SqlAuthenticationOptions()
        .setAuthenticationQuery("SELECT password, email FROM users WHERE username = ?"),
      row -> new JsonObject()
        .put("email", row.getString("email"))
        .put("username", "other")
        .put("amr", new JsonArray().add("other")));

    Credentials authInfo = new UsernamePasswordCredentials("lopus", "secret");

    authn.authenticate(authInfo)
      .onComplete(authenticate -> {
        should.assertTrue(authenticate.succeeded());
        final User user = authenticate.result();
        should.assertNotNull(user);
        should.assertEquals("lopus", user.principal().getString("username"));
        should.assertEquals(new JsonArray().add("pwd"), user.principal().getJsonArray("amr"));
        should.assertEquals("lopus@vertx.io", user.principal().getString("email"));
        should.assertFalse(user.attributes().containsKey("email"));
        test.complete();
      });
  }

  @Test
  public void testAuthenticateWithFailingPrincipalMapper(TestContext should) {
    final Async test = should.async();

    AuthenticationProvider authn = SqlAuthentication.create(mysql,
      new SqlAuthenticationOptions()
        .setAuthenticationQuery("SELECT password, email FROM users WHERE username = ?"),
      row -> {
        throw new IllegalStateException("mapper failure");
      });

    Credentials authInfo = new UsernamePasswordCredentials("lopus", "secret");

    authn.authenticate(authInfo)
      .onComplete(authenticate -> {
        should.assertTrue(authenticate.failed());
        should.assertEquals("Failure in authentication", authenticate.cause().getMessage());
        test.complete();
      });
  }

  @Test
  public void testAuthoriseHasRole(TestContext should) {
    final Async test = should.async();

    Credentials authInfo = new UsernamePasswordCredentials("lopus", "secret");

    AuthenticationProvider authn = SqlAuthentication.create(mysql);

    authn.authenticate(authInfo)
      .onComplete(authenticate -> {
        should.assertTrue(authenticate.succeeded());
        final User user = authenticate.result();
        should.assertNotNull(user);
        AuthorizationProvider authz = SqlAuthorization.create(mysql);
        authz.getAuthorizations(user)
          .onComplete(getAuthorizations -> {
            should.assertTrue(getAuthorizations.succeeded());
            // attest
            should.assertTrue(RoleBasedAuthorization.create("dev").match(user));
            test.complete();
          });
      });
  }

  @Test
  public void testAuthoriseNotHasRole(TestContext should) {
    final Async test = should.async();

    Credentials authInfo = new UsernamePasswordCredentials("lopus", "secret");

    AuthenticationProvider authn = SqlAuthentication.create(mysql);

    authn.authenticate(authInfo)
      .onComplete(authenticate -> {
        should.assertTrue(authenticate.succeeded());
        final User user = authenticate.result();
        should.assertNotNull(user);
        AuthorizationProvider authz = SqlAuthorization.create(mysql);
        authz.getAuthorizations(user)
          .onComplete(getAuthorizations -> {
            should.assertTrue(getAuthorizations.succeeded());
            // attest
            should.assertFalse(RoleBasedAuthorization.create("manager").match(user));
            test.complete();
          });
      });
  }

  @Test
  public void testAuthoriseHasPermission(TestContext should) {
    final Async test = should.async();

    Credentials authInfo = new UsernamePasswordCredentials("lopus", "secret");

    AuthenticationProvider authn = SqlAuthentication.create(mysql);

    authn.authenticate(authInfo)
      .onComplete(authenticate -> {
        should.assertTrue(authenticate.succeeded());
        final User user = authenticate.result();
        should.assertNotNull(user);
        AuthorizationProvider authz = SqlAuthorization.create(mysql);
        authz.getAuthorizations(user)
          .onComplete(getAuthorizations -> {
            should.assertTrue(getAuthorizations.succeeded());
            // attest
            should.assertTrue(PermissionBasedAuthorization.create("commit_code").match(user));
            test.complete();
          });
      });
  }

  @Test
  public void testAuthoriseNotHasPermission(TestContext should) {
    final Async test = should.async();

    Credentials authInfo = new UsernamePasswordCredentials("lopus", "secret");

    AuthenticationProvider authn = SqlAuthentication.create(mysql);

    authn.authenticate(authInfo)
      .onComplete(authenticate -> {
        should.assertTrue(authenticate.succeeded());
        final User user = authenticate.result();
        should.assertNotNull(user);
        AuthorizationProvider authz = SqlAuthorization.create(mysql);
        authz.getAuthorizations(user)
          .onComplete(getAuthorizations -> {
            should.assertTrue(getAuthorizations.succeeded());
            // attest
            should.assertFalse(PermissionBasedAuthorization.create("eat_sandwich").match(user));
            test.complete();
          });
      });
  }
}
