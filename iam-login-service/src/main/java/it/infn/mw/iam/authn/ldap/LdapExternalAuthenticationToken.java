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

import static it.infn.mw.iam.authn.DefaultExternalAuthenticationInfoBuilder.LDAP_TYPE;
import static it.infn.mw.iam.authn.DefaultExternalAuthenticationInfoBuilder.TYPE_ATTR;

import java.util.Collection;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

import org.springframework.security.core.GrantedAuthority;

import com.google.common.collect.Maps;

import it.infn.mw.iam.authn.AbstractExternalAuthenticationToken;
import it.infn.mw.iam.authn.ExternalAccountLinker;
import it.infn.mw.iam.authn.ExternalAuthenticationInfoBuilder;
import it.infn.mw.iam.authn.ExternalAuthenticationRegistrationInfo;
import it.infn.mw.iam.authn.ExternalAuthenticationRegistrationInfo.ExternalAuthenticationType;
import it.infn.mw.iam.persistence.model.IamAccount;

public class LdapExternalAuthenticationToken
    extends AbstractExternalAuthenticationToken<LdapAuthenticationInfo> {

  private static final long serialVersionUID = 1L;

  public LdapExternalAuthenticationToken(LdapAuthenticationInfo authn, Object principal,
      Object credentials) {
    super(authn, principal, credentials);
  }

  public LdapExternalAuthenticationToken(LdapAuthenticationInfo authn, Date tokenExpiration,
      Object principal, Object credentials, Collection<? extends GrantedAuthority> authorities) {
    super(authn, tokenExpiration, principal, credentials, authorities);
  }

  @Override
  public Map<String, String> buildAuthnInfoMap(ExternalAuthenticationInfoBuilder visitor) {
    return visitor.buildInfoMap(this);
  }

  @Override
  public ExternalAuthenticationRegistrationInfo toExernalAuthenticationRegistrationInfo() {
    LdapAuthenticationInfo info = getExternalAuthentication();
    ExternalAuthenticationRegistrationInfo ri =
        new ExternalAuthenticationRegistrationInfo(ExternalAuthenticationType.LDAP);

    ri.setAdditionalAttributes(Maps.newHashMap());
    ri.setIssuer(info.getProvider());
    ri.setSubject(info.getSubject());
    ri.setEmail(info.getEmail());
    ri.setGivenName(info.getGivenName());
    ri.setFamilyName(info.getFamilyName());
    ri.setSuggestedUsername(info.getUsername());
    ri.getAdditionalAttributes().putAll(buildAuthnInfoMap());

    return ri;
  }

  @Override
  public void linkToIamAccount(ExternalAccountLinker visitor, IamAccount account) {
    visitor.linkToIamAccount(account, this);
  }

  @Override
  public Map<String, String> buildAuthnInfoMap() {
    LdapAuthenticationInfo info = getExternalAuthentication();
    Map<String, String> infoMap = new HashMap<>();

    infoMap.put(TYPE_ATTR, LDAP_TYPE);
    infoMap.put("provider", info.getProvider());
    infoMap.put("sub", info.getSubject());
    if (info.getDn() != null) {
      infoMap.put("dn", info.getDn());
    }
    if (info.getAttributes() != null) {
      infoMap.putAll(info.getAttributes());
    }

    return infoMap;
  }

  @Override
  public String toString() {
    StringBuilder sb = new StringBuilder();
    sb.append(getClass().getSimpleName()).append(" [");
    sb.append("Principal=").append(getPrincipal()).append(", ");
    sb.append("Credentials=[PROTECTED], ");
    sb.append("Authenticated=").append(isAuthenticated()).append(", ");
    sb.append("Details=").append(getDetails()).append(", ");
    sb.append("Granted Authorities=").append(this.getAuthorities()).append(", ");
    sb.append("Authentication Method References=").append(this.getAuthenticationMethodReferences());
    sb.append("]");
    return sb.toString();
  }
}
