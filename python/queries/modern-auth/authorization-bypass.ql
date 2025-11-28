/**
 * @name Authorization Bypass Through Parameter Manipulation in Python
 * @description Detects authorization bypass where roles or permissions can be manipulated
 * @kind problem
 * @problem.severity critical
 * @security-severity 9.5
 * @precision high
 * @id py/authorization-bypass
 * @tags security
 *       external/cwe/cwe-285
 *       authorization
 *       bypass
 */

import python

/**
 * Unsafe role assignment from user input
 */
class UnsafeRoleAssignment extends Assignment {
  DataFlow::Node source;
  
  UnsafeRoleAssignment() {
    exists(AttributeAccess target, AttributeAccess reqData |
      target = this.getTarget() and
      target.getName() in ["role", "roles", "is_admin", "permissions", 
                          "is_staff", "is_superuser", "user_type"] and
      reqData = this.getValue() and
      reqData.getObject().(AttributeAccess).getObject().(Name).getId() = "request" and
      reqData.getObject().(AttributeAccess).getName() in ["POST", "GET", "data", "json"] and
      source = DataFlow::exprNode(reqData)
    )
  }
  
  DataFlow::Node getSource() { result = source }
}

/**
 * Mass assignment vulnerability
 */
class MassAssignment extends CallNode {
  MassAssignment() {
    // Django model update with request data
    exists(MethodCallNode update |
      update.getMethodName() in ["update", "create"] and
      exists(CallNode dictCall |
        dictCall.getFunc().(AttributeAccess).getName() = "dict" and
        dictCall.getArg(0).(AttributeAccess).getObject().(Name).getId() = "request" and
        update.getArg(0) = dictCall
      )
    ) or
    // Using **request.data
    exists(DictUnpacking unpack |
      unpack.getArgument().(AttributeAccess).getObject().(Name).getId() = "request" and
      this.getArgByKeyword(_) = unpack
    )
  }
}

/**
 * Privilege escalation through role checking
 */
class PrivilegeEscalation extends If {
  string vulnType;
  
  PrivilegeEscalation() {
    exists(Compare comp, AttributeAccess userInput |
      comp = this.getTest() and
      userInput.getObject().(AttributeAccess).getObject().(Name).getId() = "request" and
      (
        // Checking user-provided role
        (comp.getLeft() = userInput and
         userInput.getName() = "role" and
         comp.getRight().(StringLiteral).getValue() = "admin" and
         vulnType = "role-check-from-input") or
        // Checking user-provided permissions
        (comp.getLeft() = userInput and
         userInput.getName().matches("%permission%") and
         vulnType = "permission-check-from-input")
      )
    )
  }
  
  string getVulnerabilityType() { result = vulnType }
}

/**
 * JWT decode without verification
 */
class UnsafeJWTDecode extends CallNode {
  UnsafeJWTDecode() {
    this.getFunc().(AttributeAccess).getName() = "decode" and
    this.getFunc().(AttributeAccess).getObject().(Name).getId() = "jwt" and
    // Check if verify is disabled
    exists(Keyword kwarg |
      kwarg = this.getAKeyword() and
      kwarg.getKey() = "verify" and
      kwarg.getValue().(BooleanLiteral).booleanValue() = false
    )
  }
}

from AstNode issue, string message
where
  (issue instanceof UnsafeRoleAssignment and
   message = "User role/permission directly assigned from request data") or
  (issue instanceof MassAssignment and
   message = "Mass assignment vulnerability allows setting unauthorized attributes") or
  (exists(PrivilegeEscalation pe |
     issue = pe and
     message = "Authorization bypass through " + pe.getVulnerabilityType())) or
  (issue instanceof UnsafeJWTDecode and
   message = "JWT decoded without signature verification")
select issue, message
