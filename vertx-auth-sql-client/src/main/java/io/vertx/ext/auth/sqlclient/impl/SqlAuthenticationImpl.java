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

package io.vertx.ext.auth.sqlclient.impl;

import io.vertx.core.Future;
import io.vertx.core.internal.logging.Logger;
import io.vertx.core.internal.logging.LoggerFactory;
import io.vertx.ext.auth.hashing.HashingStrategy;
import io.vertx.ext.auth.User;
import io.vertx.ext.auth.authentication.CredentialValidationException;
import io.vertx.ext.auth.authentication.Credentials;
import io.vertx.ext.auth.authentication.UsernamePasswordCredentials;
import io.vertx.ext.auth.sqlclient.SqlAuthentication;
import io.vertx.ext.auth.sqlclient.SqlAuthenticationOptions;
import io.vertx.sqlclient.Row;
import io.vertx.sqlclient.SqlClient;
import io.vertx.sqlclient.Tuple;

import io.vertx.core.json.JsonObject;

import java.util.Collections;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;

/**
 * @author <a href="http://tfox.org">Tim Fox</a>
 */
public class SqlAuthenticationImpl implements SqlAuthentication {

  private static final Logger LOG = LoggerFactory.getLogger(SqlAuthenticationImpl.class);

  private final SqlClient client;
  private final SqlAuthenticationOptions options;
  private final Function<Row, JsonObject> principalMapper;
  private final HashingStrategy strategy = HashingStrategy.load();

  public SqlAuthenticationImpl(SqlClient client, SqlAuthenticationOptions options) {
    this(client, options, null);
  }

  public SqlAuthenticationImpl(SqlClient client, SqlAuthenticationOptions options, Function<Row, JsonObject> principalMapper) {
    this.client = Objects.requireNonNull(client);
    this.options = Objects.requireNonNull(options);
    this.principalMapper = principalMapper;
  }

  @Override
  public Future<User> authenticate(Credentials credentials) {
    final UsernamePasswordCredentials authInfo;

    try {
      try {
        authInfo = (UsernamePasswordCredentials) credentials;
      } catch (ClassCastException e) {
        throw new CredentialValidationException("Invalid credentials type", e);
      }
      authInfo.checkValid(null);
    } catch (RuntimeException e) {
      return Future.failedFuture(e);
    }

    return client
      .preparedQuery(options.getAuthenticationQuery())
      .execute(Tuple.of(authInfo.getUsername()))
      .compose(rows -> {
        switch (rows.size()) {
          case 0: {
            // Unknown user/password
            return Future.failedFuture("Invalid username/password");
          }
          case 1: {
            Row row = rows.iterator().next();
            String hashedStoredPwd = row.getString(0);
            if (strategy.verify(hashedStoredPwd, authInfo.getPassword())) {
              User user = User.fromName(authInfo.getUsername());
              // metadata "amr"
              user.principal().put("amr", Collections.singletonList("pwd"));
              if (principalMapper != null) {
                JsonObject mapped;
                try {
                  mapped = principalMapper.apply(row);
                } catch (RuntimeException e) {
                  LOG.error("Failed to map the authentication query row", e);
                  return Future.failedFuture("Failure in authentication");
                }
                if (mapped != null) {
                  JsonObject principal = user.principal();
                  for (Map.Entry<String, Object> entry : mapped) {
                    if (!principal.containsKey(entry.getKey())) {
                      principal.put(entry.getKey(), entry.getValue());
                    }
                  }
                }
              }
              return Future.succeededFuture(user);
            } else {
              return Future.failedFuture("Invalid username/password");
            }
          }
          default: {
            // More than one row returned!
            return Future.failedFuture("Failure in authentication");
          }
        }
      });
  }

  @Override
  public String hash(String id, Map<String, String> params, String salt, String password) {
    return strategy.hash(id, params, salt, password);
  }
}
