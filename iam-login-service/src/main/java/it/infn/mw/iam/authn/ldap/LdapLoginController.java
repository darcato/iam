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

import static it.infn.mw.iam.authn.ldap.LdapAuthenticationFilter.LDAP_LOGIN_URL;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

import it.infn.mw.iam.config.ldap.IamLdapProperties;

/**
 * Renders a standalone LDAP login page. It is used as the external authentication URL for LDAP
 * account linking and for registration flows that require LDAP authentication.
 */
@Controller
public class LdapLoginController {

  private final IamLdapProperties ldapProperties;

  public LdapLoginController(IamLdapProperties ldapProperties) {
    this.ldapProperties = ldapProperties;
  }

  @GetMapping(LDAP_LOGIN_URL)
  public String ldapLoginPage(Model model) {
    if (!ldapProperties.isEnabled()) {
      return "redirect:/login";
    }
    model.addAttribute("ldapProperties", ldapProperties);
    return "iam/ldap-login";
  }
}
