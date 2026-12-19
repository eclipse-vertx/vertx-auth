/*
 * Copyright 2014 Red Hat, Inc.
 *
 *  All rights reserved. This program and the accompanying materials
 *  are made available under the terms of the Eclipse Public License v1.0
 *  and Apache License v2.0 which accompanies this distribution.
 *
 *  The Eclipse Public License is available at
 *  http://www.eclipse.org/legal/epl-v10.html
 *
 *  The Apache License v2.0 is available at
 *  http://www.opensource.org/licenses/apache2.0.php
 *
 *  You may elect to redistribute this code under either of these licenses.
 */

package io.vertx.ext.auth.sqlclient;

import io.vertx.codegen.annotations.GenIgnore;
import io.vertx.codegen.annotations.VertxGen;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.auth.authentication.AuthenticationProvider;
import io.vertx.ext.auth.sqlclient.impl.SqlAuthenticationImpl;
import io.vertx.sqlclient.Row;
import io.vertx.sqlclient.SqlClient;

import java.util.Map;
import java.util.function.Function;

/**
 * Factory interface for creating {@link io.vertx.ext.auth.authentication.AuthenticationProvider} instances that use the Vert.x SQL client.
 *
 * @author <a href="mailto:plopes@redhat.com">Paulo Lopes</a>
 */
@VertxGen
public interface SqlAuthentication extends AuthenticationProvider {

  /**
   * Create a SQL auth provider implementation
   *
   * @param client the SQL client instance
   * @return the auth provider
   */
  static SqlAuthentication create(SqlClient client) {
    return create(client, new SqlAuthenticationOptions());
  }

  /**
   * Create a SQL auth provider implementation
   *
   * @param client  the SQL client instance
   * @param options authentication options
   * @return the auth provider
   */
  static SqlAuthentication create(SqlClient client, SqlAuthenticationOptions options) {
    return new SqlAuthenticationImpl(client, options);
  }

  /**
   * Create a SQL auth provider implementation that adds data from the authentication query row
   * to the principal of the authenticated user.
   * <p>
   * The authentication query must return the hashed password in the first column. After the
   * password is verified, the {@code principalMapper} receives the complete row: all the columns
   * that the query returns, including the hashed password. The mapper must handle this data with
   * care, and must not copy the hashed password or other secrets into the user.
   * <p>
   * The JSON object returned by the mapper is merged into the {@link io.vertx.ext.auth.User#principal()}
   * of the authenticated user. The keys that the principal already holds, {@code username} and
   * {@code amr}, are kept. When the mapper throws an exception, the authentication fails.
   *
   * @param client          the SQL client instance
   * @param options         authentication options
   * @param principalMapper maps the authenticated row to extra principal data, may return {@code null}
   * @return the auth provider
   */
  @GenIgnore(GenIgnore.PERMITTED_TYPE)
  static SqlAuthentication create(SqlClient client, SqlAuthenticationOptions options, Function<Row, JsonObject> principalMapper) {
    return new SqlAuthenticationImpl(client, options, principalMapper);
  }

  /**
   * Hashes a password to be stored.
   * <p>
   * See: {@link io.vertx.ext.auth.HashingStrategy#hash(String, Map, String, String)}
   */
  String hash(String id, Map<String, String> params, String salt, String password);

  /**
   * Hashes a password to be stored.
   * <p>
   * See: {@link io.vertx.ext.auth.HashingStrategy#hash(String, Map, String, String)}
   */
  default String hash(String id, String salt, String password) {
    return hash(id, null, salt, password);
  }
}
