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
<%@ taglib prefix="t" tagdir="/WEB-INF/tags/iam"%>
<t:page title="LDAP log in">
  <jsp:body>
    <div id="login-error">
      <c:if test="${ param.error != null }">
        <div class="alert alert-danger">
          <strong>LDAP authentication error</strong>
          <div><c:out value="${SPRING_SECURITY_LAST_EXCEPTION.message}" /></div>
        </div>
      </c:if>
    </div>

    <div style="text-align: center">
      <h3><c:out value="${loginPageConfiguration.ldapLoginTitle}" /></h3>
    </div>

    <div class="container-spacer">
      <jsp:include page="ldap-login-form.jsp" />
    </div>
  </jsp:body>
</t:page>
