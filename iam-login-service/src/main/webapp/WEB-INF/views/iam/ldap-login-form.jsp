<%--

    Copyright (c) Istituto Nazionale di Fisica Nucleare (INFN). 2016-2021

    Licensed under the Apache License, Version 2.0 (the "License");
    you may not use this file except in compliance with the License.
    You may obtain a copy of the License at

        http://www.apache.org/licenses/LICENSE-2.0

    Unless required by applicable law or agreed to in writing, software
    distributed under the License is distributed on an "AS IS" BASIS,
    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
    See the License for the specific language governing permissions and
    limitations under the License.

--%>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core"%>
<%@ taglib prefix="fn" uri="http://java.sun.com/jsp/jstl/functions"%>
<form id="ldap-login-form" class="ext-authn-login-button" action="/ldap/login" method="post">
  <div class="signin-preamble text-muted">
    Sign in with your <c:out value="${loginPageConfiguration.ldapLoginTitle}" /> credentials
  </div>
  <div class="form-group">
    <div class="input-group">
      <span class="input-group-addon">
        <i class="glyphicon glyphicon-user"></i>
      </span>
      <input id="ldap-username" class="form-control" type="text" placeholder="LDAP username"
        autocomplete="off" spellcheck="false" name="username">
    </div>
  </div>
  <div class="form-group">
    <div class="input-group">
      <span class="input-group-addon">
        <i class="glyphicon glyphicon-lock"></i>
      </span>
      <input id="ldap-password" name="password" class="form-control" type="password"
        placeholder="LDAP password">
    </div>
  </div>
  <div>
    <input type="hidden" name="${_csrf.parameterName}" value="${_csrf.token}">
    <input id="ldap-login-submit" type="submit" class="btn btn-default btn-block"
      value="${fn:escapeXml(loginPageConfiguration.ldapLoginButtonText)}" name="submit">
  </div>
</form>
