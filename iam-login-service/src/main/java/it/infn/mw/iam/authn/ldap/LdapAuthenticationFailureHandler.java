/**
 * Copyright (c) Istituto Nazionale di Fisica Nucleare (INFN). 2016-2021
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package it.infn.mw.iam.authn.ldap;

import java.io.IOException;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.WebAttributes;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;

import it.infn.mw.iam.authn.ExternalAuthenticationHandlerSupport;

public class LdapAuthenticationFailureHandler extends ExternalAuthenticationHandlerSupport
    implements AuthenticationFailureHandler {

  private static final Logger LOG = LoggerFactory.getLogger(LdapAuthenticationFailureHandler.class);

  public static final String LOGIN_ERROR_URL = "/login?error=true";

  private final String dashboardBasePath;

  public LdapAuthenticationFailureHandler(String dashboardBasePath) {
    this.dashboardBasePath = dashboardBasePath;
  }

  @Override
  public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
      AuthenticationException exception) throws IOException, ServletException {

    LOG.info("LDAP authentication failure: {}", exception.getMessage());

    request.getSession().setAttribute(WebAttributes.AUTHENTICATION_EXCEPTION, exception);
    saveAuthenticationErrorInSession(request, exception);

    if (hasOngoingAccountLinking(request)) {
      restoreSavedAuthentication(request.getSession());
      clearAccountLinkingSessionAttributes(request.getSession());
      response.sendRedirect(dashboardBasePath);
      return;
    }

    response.sendRedirect(LOGIN_ERROR_URL);
  }
}
