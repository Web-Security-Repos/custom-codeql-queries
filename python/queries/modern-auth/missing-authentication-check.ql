/**
 * @name Missing Authentication Check in Python
 * @description Detects functions performing sensitive operations without authentication
 * @kind problem
 * @problem.severity error
 * @security-severity 9.0
 * @precision high
 * @id py/missing-authentication-check
 * @tags security
 *       external/cwe/cwe-306
 *       authentication
 */

import python
import semmle.python.frameworks.Flask
import semmle.python.frameworks.Django

/**
 * Sensitive operations in Python
 */
class SensitiveOperation extends CallNode {
  string operationType;
  
  SensitiveOperation() {
    // Database operations
    (this.getMethodName() in ["save", "update", "delete", "create", "insert", 
                              "execute", "commit", "drop"] and
     operationType = "database") or
    // File operations
    (exists(Name name |
       name.getId() = "open" and
       this.getFunc() = name and
       exists(StringLiteral mode |
         mode = this.getArg(1) and
         mode.getValue() in ["w", "wb", "a", "ab", "w+", "wb+"]
       )
     ) and operationType = "file") or
    // Payment operations
    (this.getMethodName() in ["charge", "create_payment", "process_payment", 
                              "refund", "transfer"] and
     operationType = "payment") or
    // Admin operations
    (this.getMethodName().toLowerCase().matches("%admin%") and
     operationType = "admin") or
    // User management
    (this.getMethodName() in ["create_user", "delete_user", "update_user",
                              "reset_password", "change_role"] and
     operationType = "user-management")
  }
  
  string getOperationType() { result = operationType }
}

/**
 * Authentication decorators and checks
 */
class AuthenticationCheck extends AstNode {
  AuthenticationCheck() {
    // Flask/Django decorators
    this.(Decorator).getName() in ["login_required", "jwt_required", "auth_required",
                                   "requires_auth", "authenticated", "protected"] or
    // Manual authentication checks
    exists(If ifStmt, Name var |
      this = ifStmt and
      var = ifStmt.getTest().(Name) and
      var.getId() in ["current_user", "user", "is_authenticated"]
    ) or
    // Request user check
    exists(AttributeAccess access |
      this = access and
      access.getObject().(Name).getId() in ["request", "g"] and
      access.getName() in ["user", "current_user", "auth"]
    )
  }
}

/**
 * View functions and handlers
 */
class ViewFunction extends Function {
  ViewFunction() {
    // Has route decorator
    exists(Decorator dec |
      dec.getDecoratedFunction() = this and
      dec.getName() in ["route", "get", "post", "put", "delete", "api_route"]
    ) or
    // Django view
    this.getName().matches("%view%") or
    // Has request parameter
    exists(Parameter p |
      p = this.getAParameter() and
      p.getName() = "request"
    )
  }
  
  predicate hasAuthentication() {
    exists(AuthenticationCheck check |
      check.getScope() = this or
      check.(Decorator).getDecoratedFunction() = this
    )
  }
  
  predicate hasSensitiveOperation() {
    exists(SensitiveOperation op |
      op.getScope() = this
    )
  }
}

from ViewFunction func, SensitiveOperation op
where
  func.hasSensitiveOperation() and
  not func.hasAuthentication() and
  op.getScope() = func and
  not func.getLocation().getFile().getName().matches("%test%")
select op,
  "Sensitive " + op.getOperationType() + 
  " operation in function '" + func.getName() + 
  "' without authentication check"
