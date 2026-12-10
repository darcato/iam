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

import java.util.ArrayList;
import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import com.google.common.base.Strings;

@Component
@ConfigurationProperties(prefix = "ldap")
public class IamLdapProperties {

  public static class AttributeMapping {
    private String subject = "uid";
    private String username = "uid";
    private String email = "mail";
    private String givenName = "givenName";
    private String familyName = "sn";

    public String getSubject() {
      return subject;
    }

    public void setSubject(String subject) {
      this.subject = subject;
    }

    public String getUsername() {
      return username;
    }

    public void setUsername(String username) {
      this.username = username;
    }

    public String getEmail() {
      return email;
    }

    public void setEmail(String email) {
      this.email = email;
    }

    public String getGivenName() {
      return givenName;
    }

    public void setGivenName(String givenName) {
      this.givenName = givenName;
    }

    public String getFamilyName() {
      return familyName;
    }

    public void setFamilyName(String familyName) {
      this.familyName = familyName;
    }
  }

  private boolean enabled = false;

  private String providerId;

  private String url;

  private boolean startTls = false;

  private String managerDn;

  private String managerPassword;

  private String userSearchBase = "";

  private String userSearchFilter = "(uid={0})";

  private List<String> userDnPatterns = new ArrayList<>();

  private String loginTitle = "LDAP";

  private String loginButtonText = "Sign in with LDAP";

  private AttributeMapping attributes = new AttributeMapping();

  public boolean isEnabled() {
    return enabled;
  }

  public void setEnabled(boolean enabled) {
    this.enabled = enabled;
  }

  public String getProviderId() {
    return providerId;
  }

  public void setProviderId(String providerId) {
    this.providerId = providerId;
  }

  public String getEffectiveProviderId() {
    return Strings.isNullOrEmpty(providerId) ? url : providerId;
  }

  public String getUrl() {
    return url;
  }

  public void setUrl(String url) {
    this.url = url;
  }

  public boolean isStartTls() {
    return startTls;
  }

  public void setStartTls(boolean startTls) {
    this.startTls = startTls;
  }

  public String getManagerDn() {
    return managerDn;
  }

  public void setManagerDn(String managerDn) {
    this.managerDn = managerDn;
  }

  public String getManagerPassword() {
    return managerPassword;
  }

  public void setManagerPassword(String managerPassword) {
    this.managerPassword = managerPassword;
  }

  public String getUserSearchBase() {
    return userSearchBase;
  }

  public void setUserSearchBase(String userSearchBase) {
    this.userSearchBase = userSearchBase;
  }

  public String getUserSearchFilter() {
    return userSearchFilter;
  }

  public void setUserSearchFilter(String userSearchFilter) {
    this.userSearchFilter = userSearchFilter;
  }

  public List<String> getUserDnPatterns() {
    return userDnPatterns;
  }

  public void setUserDnPatterns(List<String> userDnPatterns) {
    this.userDnPatterns = userDnPatterns;
  }

  public String getLoginTitle() {
    return loginTitle;
  }

  public void setLoginTitle(String loginTitle) {
    this.loginTitle = loginTitle;
  }

  public String getLoginButtonText() {
    return loginButtonText;
  }

  public void setLoginButtonText(String loginButtonText) {
    this.loginButtonText = loginButtonText;
  }

  public AttributeMapping getAttributes() {
    return attributes;
  }

  public void setAttributes(AttributeMapping attributes) {
    this.attributes = attributes;
  }
}
