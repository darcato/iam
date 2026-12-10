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
package it.infn.mw.iam.config.ldap;

import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.ldap.core.support.DefaultTlsDirContextAuthenticationStrategy;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.ldap.DefaultSpringSecurityContextSource;
import org.springframework.security.ldap.authentication.BindAuthenticator;
import org.springframework.security.ldap.authentication.LdapAuthenticator;
import org.springframework.security.ldap.search.FilterBasedLdapUserSearch;
import org.springframework.security.web.authentication.session.ChangeSessionIdAuthenticationStrategy;

import com.google.common.base.Strings;

import it.infn.mw.iam.authn.AuthenticationSuccessHandlerHelper;
import it.infn.mw.iam.authn.ExternalAuthenticationSuccessHandler;
import it.infn.mw.iam.authn.InactiveAccountAuthenticationHander;
import it.infn.mw.iam.authn.ldap.LdapAuthenticationFailureHandler;
import it.infn.mw.iam.authn.ldap.LdapAuthenticationFilter;
import it.infn.mw.iam.authn.ldap.LdapAuthenticationProvider;
import it.infn.mw.iam.authn.util.SessionTimeoutHelper;
import it.infn.mw.iam.config.mfa.IamTotpMfaProperties;
import it.infn.mw.iam.persistence.repository.IamAccountRepository;
import it.infn.mw.iam.persistence.repository.IamTotpMfaRepository;

@Configuration
public class IamLdapConfig {

  private static final Logger LOG = LoggerFactory.getLogger(IamLdapConfig.class);

  @Bean
  public LdapAuthenticator iamLdapAuthenticator(IamLdapProperties properties) throws Exception {
    if (!properties.isEnabled()) {
      return authentication -> {
        throw new DisabledException("LDAP authentication is disabled");
      };
    }

    if (Strings.isNullOrEmpty(properties.getUrl())) {
      throw new IllegalStateException(
          "LDAP authentication is enabled but 'ldap.url' is not configured");
    }

    LOG.info("Configuring LDAP authenticator for URL '{}' (StartTLS: {})", properties.getUrl(),
        properties.isStartTls());

    DefaultSpringSecurityContextSource contextSource =
        new DefaultSpringSecurityContextSource(properties.getUrl());

    if (!Strings.isNullOrEmpty(properties.getManagerDn())) {
      contextSource.setUserDn(properties.getManagerDn());
      contextSource.setPassword(properties.getManagerPassword());
    } else {
      contextSource.setAnonymousReadOnly(true);
    }

    if (properties.isStartTls()) {
      DefaultTlsDirContextAuthenticationStrategy tlsStrategy =
          new DefaultTlsDirContextAuthenticationStrategy();
      tlsStrategy.setShutdownTlsGracefully(true);
      contextSource.setAuthenticationStrategy(tlsStrategy);
    }

    contextSource.afterPropertiesSet();

    BindAuthenticator authenticator = new BindAuthenticator(contextSource);

    boolean hasDnPatterns =
        properties.getUserDnPatterns() != null && !properties.getUserDnPatterns().isEmpty();
    boolean hasSearchFilter = !Strings.isNullOrEmpty(properties.getUserSearchFilter());

    if (hasDnPatterns) {
      authenticator.setUserDnPatterns(properties.getUserDnPatterns().toArray(new String[0]));
    }

    if (hasSearchFilter) {
      String searchBase =
          properties.getUserSearchBase() != null ? properties.getUserSearchBase() : "";
      FilterBasedLdapUserSearch userSearch =
          new FilterBasedLdapUserSearch(searchBase, properties.getUserSearchFilter(), contextSource);
      authenticator.setUserSearch(userSearch);
    }

    if (!hasDnPatterns && !hasSearchFilter) {
      throw new IllegalStateException(
          "LDAP authentication requires at least 'ldap.user-search-filter' or 'ldap.user-dn-patterns'");
    }

    authenticator.afterPropertiesSet();
    return authenticator;
  }

  @Bean
  public LdapAuthenticationProvider ldapAuthenticationProvider(IamLdapProperties ldapProperties,
      LdapAuthenticator ldapAuthenticator, SessionTimeoutHelper sessionTimeoutHelper,
      IamAccountRepository accountRepo,
      InactiveAccountAuthenticationHander inactiveAccountHandler,
      IamTotpMfaRepository totpMfaRepository, IamTotpMfaProperties iamTotpMfaProperties) {
    return new LdapAuthenticationProvider(ldapProperties, ldapAuthenticator, sessionTimeoutHelper,
        accountRepo, inactiveAccountHandler, totpMfaRepository, iamTotpMfaProperties);
  }

  @Bean(name = "ldapAuthenticationManager")
  public AuthenticationManager ldapAuthenticationManager(
      LdapAuthenticationProvider ldapAuthenticationProvider) {
    return new ProviderManager(List.of(ldapAuthenticationProvider));
  }

  @Bean(name = "ldapAuthenticationFilter")
  public LdapAuthenticationFilter ldapAuthenticationFilter(
      @Qualifier("ldapAuthenticationManager") AuthenticationManager ldapAuthenticationManager,
      AuthenticationSuccessHandlerHelper successHandlerHelper,
      @Value("${iam.dashboard.base-path:/dashboard}") String dashboardBasePath) {

    LdapAuthenticationFilter filter = new LdapAuthenticationFilter();
    filter.setAuthenticationManager(ldapAuthenticationManager);
    filter.setSessionAuthenticationStrategy(new ChangeSessionIdAuthenticationStrategy());
    filter.setAuthenticationSuccessHandler(
        new ExternalAuthenticationSuccessHandler("/start-registration", successHandlerHelper));
    filter.setAuthenticationFailureHandler(new LdapAuthenticationFailureHandler(dashboardBasePath));
    return filter;
  }

  /**
   * Prevents Spring Boot from registering the LDAP filter as a global servlet filter: it must run
   * only inside the dedicated Spring Security filter chain.
   */
  @Bean
  public FilterRegistrationBean<LdapAuthenticationFilter> ldapAuthenticationFilterRegistration(
      @Qualifier("ldapAuthenticationFilter") LdapAuthenticationFilter filter) {
    FilterRegistrationBean<LdapAuthenticationFilter> registration =
        new FilterRegistrationBean<>(filter);
    registration.setEnabled(false);
    return registration;
  }
}
