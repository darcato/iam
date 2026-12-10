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

import static it.infn.mw.iam.authn.ExternalAuthenticationHandlerSupport.EXT_AUTHN_UNREGISTERED_USER_AUTH;
import static it.infn.mw.iam.authn.multi_factor_authentication.IamAuthenticationMethodReference.AuthenticationMethodReferenceValues.EXT_LDAP_PROVIDER;

import java.util.Arrays;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.ldap.NamingException;
import org.springframework.ldap.core.DirContextOperations;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.ldap.authentication.LdapAuthenticator;

import com.google.common.base.Strings;
import com.google.common.collect.Sets;

import it.infn.mw.iam.authn.InactiveAccountAuthenticationHander;
import it.infn.mw.iam.authn.multi_factor_authentication.IamAuthenticationMethodReference;
import it.infn.mw.iam.authn.util.Authorities;
import it.infn.mw.iam.authn.util.SessionTimeoutHelper;
import it.infn.mw.iam.config.ldap.IamLdapProperties;
import it.infn.mw.iam.config.mfa.IamTotpMfaProperties;
import it.infn.mw.iam.persistence.model.IamAccount;
import it.infn.mw.iam.persistence.model.IamAuthority;
import it.infn.mw.iam.persistence.model.IamTotpMfa;
import it.infn.mw.iam.persistence.repository.IamAccountRepository;
import it.infn.mw.iam.persistence.repository.IamTotpMfaRepository;

public class LdapAuthenticationProvider implements AuthenticationProvider {

  private static final Logger LOG = LoggerFactory.getLogger(LdapAuthenticationProvider.class);

  private static final String ACR_VALUE_MFA = "https://refeds.org/profile/mfa";

  private final IamLdapProperties ldapProperties;
  private final LdapAuthenticator ldapAuthenticator;
  private final SessionTimeoutHelper sessionTimeoutHelper;
  private final IamAccountRepository accountRepo;
  private final InactiveAccountAuthenticationHander inactiveAccountHandler;
  private final IamTotpMfaRepository totpMfaRepository;
  private final IamTotpMfaProperties iamTotpMfaProperties;

  public LdapAuthenticationProvider(IamLdapProperties ldapProperties,
      LdapAuthenticator ldapAuthenticator, SessionTimeoutHelper sessionTimeoutHelper,
      IamAccountRepository accountRepo,
      InactiveAccountAuthenticationHander inactiveAccountHandler,
      IamTotpMfaRepository totpMfaRepository, IamTotpMfaProperties iamTotpMfaProperties) {
    this.ldapProperties = ldapProperties;
    this.ldapAuthenticator = ldapAuthenticator;
    this.sessionTimeoutHelper = sessionTimeoutHelper;
    this.accountRepo = accountRepo;
    this.inactiveAccountHandler = inactiveAccountHandler;
    this.totpMfaRepository = totpMfaRepository;
    this.iamTotpMfaProperties = iamTotpMfaProperties;
  }

  @Override
  public Authentication authenticate(final Authentication authentication)
      throws AuthenticationException {

    if (!supports(authentication.getClass())) {
      return null;
    }

    if (!(authentication instanceof LdapPendingAuthenticationToken pendingToken)) {
      return null;
    }

    if (!ldapProperties.isEnabled()) {
      throw new DisabledException("LDAP authentication is disabled");
    }

    String submittedUsername = pendingToken.getName();
    Object credentials = pendingToken.getCredentials();

    if (Strings.isNullOrEmpty(submittedUsername) || credentials == null
        || Strings.isNullOrEmpty(credentials.toString())) {
      throw new BadCredentialsException("Bad credentials");
    }

    DirContextOperations userData;
    try {
      UsernamePasswordAuthenticationToken bindRequest =
          new UsernamePasswordAuthenticationToken(submittedUsername, credentials);
      userData = ldapAuthenticator.authenticate(bindRequest);
    } catch (AuthenticationException e) {
      LOG.debug("LDAP authentication failed for user '{}': {}", submittedUsername, e.getMessage());
      throw new BadCredentialsException("Bad credentials", e);
    } catch (NamingException e) {
      LOG.error("LDAP directory error during authentication for user '{}': {}", submittedUsername,
          e.getMessage());
      throw new AuthenticationServiceException("LDAP authentication service error", e);
    }

    LdapAuthenticationInfo info = extractAuthenticationInfo(submittedUsername, userData);

    Optional<IamAccount> account =
        accountRepo.findByLdapId(info.getProvider(), info.getSubject());

    if (account.isEmpty()) {
      return unregisteredLdapAuthentication(info);
    }

    inactiveAccountHandler.handleInactiveAccount(account.get());
    return registeredLdapAuthentication(account.get(), info);
  }

  private LdapAuthenticationInfo extractAuthenticationInfo(String submittedUsername,
      DirContextOperations userData) {

    IamLdapProperties.AttributeMapping mapping = ldapProperties.getAttributes();

    String dn = userData.getNameInNamespace();
    if (Strings.isNullOrEmpty(dn) && userData.getDn() != null) {
      dn = userData.getDn().toString();
    }

    String subject;
    if ("dn".equalsIgnoreCase(mapping.getSubject())) {
      subject = dn;
    } else {
      subject = getAttributeValue(userData, mapping.getSubject());
      if (Strings.isNullOrEmpty(subject)) {
        subject = !Strings.isNullOrEmpty(dn) ? dn : submittedUsername;
      }
    }

    String username = getAttributeValue(userData, mapping.getUsername());
    if (Strings.isNullOrEmpty(username)) {
      username = submittedUsername;
    }

    String email = getAttributeValue(userData, mapping.getEmail());
    String givenName = getAttributeValue(userData, mapping.getGivenName());
    String familyName = getAttributeValue(userData, mapping.getFamilyName());

    Map<String, String> attrs = new HashMap<>();
    putIfPresent(attrs, mapping.getUsername(), username);
    putIfPresent(attrs, mapping.getEmail(), email);
    putIfPresent(attrs, mapping.getGivenName(), givenName);
    putIfPresent(attrs, mapping.getFamilyName(), familyName);
    putIfPresent(attrs, "dn", dn);

    return new LdapAuthenticationInfo(ldapProperties.getEffectiveProviderId(), subject, dn,
        username, email, givenName, familyName, attrs);
  }

  private String getAttributeValue(DirContextOperations userData, String attributeName) {
    if (Strings.isNullOrEmpty(attributeName)) {
      return null;
    }
    return userData.getStringAttribute(attributeName);
  }

  private void putIfPresent(Map<String, String> map, String key, String value) {
    if (!Strings.isNullOrEmpty(key) && !Strings.isNullOrEmpty(value)) {
      map.put(key, value);
    }
  }

  private Authentication registeredLdapAuthentication(IamAccount account,
      LdapAuthenticationInfo info) {

    Optional<IamTotpMfa> mfaSettings = totpMfaRepository.findByAccount(account);
    boolean active = mfaSettings.map(IamTotpMfa::isActive).orElse(false);
    boolean mandatory = iamTotpMfaProperties.isMultiFactorMandatory();

    if (active || mandatory) {
      return preAuthenticated(account, info);
    }

    return fullyAuthenticated(account, info);
  }

  private Authentication fullyAuthenticated(IamAccount account, LdapAuthenticationInfo info) {
    Set<IamAuthenticationMethodReference> refs = new HashSet<>();
    refs.add(new IamAuthenticationMethodReference(EXT_LDAP_PROVIDER.getValue()));
    Date tokenExpiration = Date.from(sessionTimeoutHelper.getDefaultSessionExpirationTime());

    LdapExternalAuthenticationToken extToken = new LdapExternalAuthenticationToken(info,
        tokenExpiration, account.getUsername(), null, convert(account.getAuthorities()));
    extToken.setAuthenticationMethodReferences(refs);
    return extToken;
  }

  private Authentication preAuthenticated(IamAccount account, LdapAuthenticationInfo info) {
    Set<IamAuthenticationMethodReference> refs = new HashSet<>();
    refs.add(new IamAuthenticationMethodReference(EXT_LDAP_PROVIDER.getValue()));
    Date tokenExpiration = Date.from(sessionTimeoutHelper.getDefaultSessionExpirationTime());
    List<GrantedAuthority> currentAuthorities = List.of(Authorities.ROLE_PRE_AUTHENTICATED);
    Set<GrantedAuthority> fullyAuthenticatedAuthorities =
        Sets.newHashSet(convert(account.getAuthorities()));

    LdapExternalAuthenticationToken extToken = new LdapExternalAuthenticationToken(info,
        tokenExpiration, account.getUsername(), null, currentAuthorities);
    extToken.setAuthenticationMethodReferences(refs);
    extToken.setFullyAuthenticatedAuthorities(fullyAuthenticatedAuthorities);
    extToken.setDetails(Map.of("acr", ACR_VALUE_MFA));
    return extToken;
  }

  private Authentication unregisteredLdapAuthentication(LdapAuthenticationInfo info) {
    String principalName = !Strings.isNullOrEmpty(info.getUsername())
        ? info.getUsername()
        : info.getSubject();
    return new LdapExternalAuthenticationToken(info,
        Date.from(sessionTimeoutHelper.getDefaultSessionExpirationTime()), principalName, null,
        Arrays.asList(EXT_AUTHN_UNREGISTERED_USER_AUTH));
  }

  private List<GrantedAuthority> convert(Set<IamAuthority> authorities) {
    return authorities.stream()
      .map(auth -> new SimpleGrantedAuthority(auth.getAuthority()))
      .collect(Collectors.toList());
  }

  @Override
  public boolean supports(Class<?> authentication) {
    return LdapPendingAuthenticationToken.class.isAssignableFrom(authentication);
  }
}
