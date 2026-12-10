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

import java.io.Serializable;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

public class LdapAuthenticationInfo implements Serializable {

  private static final long serialVersionUID = 1L;

  private final String provider;
  private final String subject;
  private final String dn;
  private final String username;
  private final String email;
  private final String givenName;
  private final String familyName;
  private final Map<String, String> attributes;

  public LdapAuthenticationInfo(String provider, String subject, String dn, String username,
      String email, String givenName, String familyName, Map<String, String> attributes) {
    this.provider = provider;
    this.subject = subject;
    this.dn = dn;
    this.username = username;
    this.email = email;
    this.givenName = givenName;
    this.familyName = familyName;
    this.attributes = attributes != null
        ? Collections.unmodifiableMap(new HashMap<>(attributes))
        : Collections.emptyMap();
  }

  public String getProvider() {
    return provider;
  }

  public String getSubject() {
    return subject;
  }

  public String getDn() {
    return dn;
  }

  public String getUsername() {
    return username;
  }

  public String getEmail() {
    return email;
  }

  public String getGivenName() {
    return givenName;
  }

  public String getFamilyName() {
    return familyName;
  }

  public Map<String, String> getAttributes() {
    return attributes;
  }

  @Override
  public int hashCode() {
    return Objects.hash(provider, subject, dn);
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj)
      return true;
    if (obj == null || getClass() != obj.getClass())
      return false;
    LdapAuthenticationInfo other = (LdapAuthenticationInfo) obj;
    return Objects.equals(provider, other.provider) && Objects.equals(subject, other.subject)
        && Objects.equals(dn, other.dn);
  }

  @Override
  public String toString() {
    return "LdapAuthenticationInfo [provider=" + provider + ", subject=" + subject + ", dn=" + dn
        + ", username=" + username + "]";
  }
}
