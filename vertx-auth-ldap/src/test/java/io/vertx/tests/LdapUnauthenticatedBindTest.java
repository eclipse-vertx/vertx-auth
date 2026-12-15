/*
 * Copyright (c) 2011-2026 Contributors to the Eclipse Foundation
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0, or the Apache License, Version 2.0
 * which is available at https://www.apache.org/licenses/LICENSE-2.0.
 *
 * SPDX-License-Identifier: EPL-2.0 OR Apache-2.0
 */
package io.vertx.tests;

import io.vertx.ext.auth.authentication.UsernamePasswordCredentials;
import io.vertx.ext.auth.ldap.LdapAuthentication;
import io.vertx.ext.auth.ldap.LdapAuthenticationOptions;
import io.vertx.ext.unit.Async;
import io.vertx.ext.unit.TestContext;
import io.vertx.ext.unit.junit.RunTestOnContext;
import io.vertx.ext.unit.junit.VertxUnitRunner;
import org.apache.directory.api.ldap.model.exception.LdapException;
import org.apache.directory.api.ldap.model.name.Dn;
import org.apache.directory.server.annotations.CreateLdapServer;
import org.apache.directory.server.annotations.CreateTransport;
import org.apache.directory.server.core.annotations.ApplyLdifFiles;
import org.apache.directory.server.core.annotations.CreateDS;
import org.apache.directory.server.core.annotations.CreatePartition;
import org.apache.directory.server.core.api.interceptor.BaseInterceptor;
import org.apache.directory.server.core.api.interceptor.context.BindOperationContext;
import org.apache.directory.server.core.integ.CreateLdapServerRule;
import org.junit.*;
import org.junit.runner.RunWith;

@CreateDS(name = "unauthenticatedBindDS", partitions = {@CreatePartition(name = "test", suffix = "dc=myorg,dc=com")})
@CreateLdapServer(transports = {@CreateTransport(protocol = "LDAP", address = "localhost")})
@ApplyLdifFiles({"ldap.ldif"})
@RunWith(VertxUnitRunner.class)
public class LdapUnauthenticatedBindTest {

  // ApacheDS always refuses unauthenticated binds, this interceptor makes it accept them
  public static class UnauthenticatedBindInterceptor extends BaseInterceptor {

    @Override
    public void bind(BindOperationContext bindContext) throws LdapException {
      byte[] credentials = bindContext.getCredentials();
      if (!Dn.isNullOrEmpty(bindContext.getDn()) && (credentials == null || credentials.length == 0)) {
        bindContext.setSession(directoryService.getSession());
        return;
      }
      next(bindContext);
    }
  }

  @Rule
  public final RunTestOnContext rule = new RunTestOnContext();

  @ClassRule
  public static final CreateLdapServerRule serverRule = new CreateLdapServerRule();

  private LdapAuthentication authProvider;

  @BeforeClass
  public static void allowUnauthenticatedBinds() throws Exception {
    serverRule.getDirectoryService().addFirst(new UnauthenticatedBindInterceptor());
  }

  @Before
  public void setUp() {
    LdapAuthenticationOptions ldapOptions = new LdapAuthenticationOptions()
      .setUrl("ldap://localhost:" + serverRule.getLdapServer().getPort())
      .setAuthenticationQuery("uid={0},ou=Users,dc=myorg,dc=com");

    authProvider = LdapAuthentication.create(rule.vertx(), ldapOptions);
  }

  @Test
  public void testAuthenticateFailEmptyPassword(TestContext should) {
    final Async test = should.async();

    UsernamePasswordCredentials credentials = new UsernamePasswordCredentials("tim", "");
    authProvider.authenticate(credentials)
      .onSuccess(user -> should.fail("Should have failed"))
      .onFailure(thr -> {
        should.assertNotNull(thr);
        test.complete();
      });
  }

  @Test
  public void testAuthenticate(TestContext should) {
    final Async test = should.async();

    UsernamePasswordCredentials credentials = new UsernamePasswordCredentials("tim", "sausages");
    authProvider.authenticate(credentials)
      .onFailure(should::fail)
      .onSuccess(user -> {
        should.assertNotNull(user);
        test.complete();
      });
  }

  @Test
  public void testAuthenticateFailWrongPassword(TestContext should) {
    final Async test = should.async();

    UsernamePasswordCredentials credentials = new UsernamePasswordCredentials("tim", "wrongpassword");
    authProvider.authenticate(credentials)
      .onSuccess(user -> should.fail("Should have failed"))
      .onFailure(thr -> {
        should.assertNotNull(thr);
        test.complete();
      });
  }
}
