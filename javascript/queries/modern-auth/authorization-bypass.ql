/**
 * @name Authorization Bypass Through Parameter Manipulation
 * @description Detects potential authorization bypass where user role or permissions can be manipulated
 * @kind problem
 * @problem.severity critical
 * @security-severity 9.5
 * @precision high
 * @id js/authorization-bypass
 * @tags security
 *       external/cwe/cwe-285
 *       authorization
 *       bypass
 */

import javascript

/**
 * User-controlled role/permission assignment
 */
class UnsafeRoleAssignment extends DataFlow::Node {
  DataFlow::Node source;
  
  UnsafeRoleAssignment() {
    exists(DataFlow::PropWrite write |
      // Assignment to role/permission properties
      write.getPropertyName() in ["role", "roles", "isAdmin", "admin", "permissions",
                                  "privilege", "privileges", "access", "accessLevel",
                                  "userType", "accountType", "isModerator", "isOwner"] and
      // Source is from user input
      exists(DataFlow::PropRead read |
        read.getBase().asExpr().(VarAccess).getName() in ["req", "request"] and
        read.getPropertyName() in ["body", "query", "params"] and
        source = read.getAPropertyRead() and
        write.getRhs() = source
      ) and
      this = write
    )
  }
  
  DataFlow::Node getSource() { result = source }
}

/**
 * Mass assignment vulnerability
 */
class MassAssignment extends DataFlow::CallNode {
  MassAssignment() {
    // Object spread with user input
    exists(ObjectExpr obj, SpreadElement spread |
      obj.hasSpreadElement(spread) and
      exists(DataFlow::PropRead read |
        read.getBase().asExpr().(VarAccess).getName() in ["req", "request"] and
        read.getPropertyName() in ["body", "query"] and
        spread.getInit().flow() = read
      ) and
      this.getArgument(0).asExpr() = obj
    ) or
    // Object.assign with user input
    this.getCalleeName() = "assign" and
    this = DataFlow::globalVarRef("Object").getAMemberCall("assign") and
    exists(DataFlow::PropRead read |
      read.getBase().asExpr().(VarAccess).getName() in ["req", "request"] and
      read.getPropertyName() in ["body", "query"] and
      this.getArgument(1) = read
    )
  }
}

/**
 * Privilege escalation through direct comparison
 */
class PrivilegeEscalation extends IfStmt {
  string checkType;
  
  PrivilegeEscalation() {
    exists(BinaryExpr comp |
      comp = this.getCondition() and
      comp.getOperator() in ["==", "==="] and
      exists(DataFlow::Node left, DataFlow::Node right |
        left.asExpr() = comp.getLeftOperand() and
        right.asExpr() = comp.getRightOperand() and
        (
          // Checking user-provided role against string
          (left.asExpr().(PropAccess).getPropertyName() in ["role", "type", "level"] and
           left.asExpr().(PropAccess).getBase().(PropAccess).getBase().(VarAccess).getName() = "req" and
           right.asExpr() instanceof ConstantString and
           checkType = "role-check-from-input") or
          // Using user ID from request for admin check
          (left.asExpr().(PropAccess).toString().matches("%req.%.userId%") and
           right.asExpr().(PropAccess).toString().matches("%admin%") and
           checkType = "admin-id-comparison")
        )
      )
    )
  }
  
  string getCheckType() { result = checkType }
}

/**
 * Unsafe JWT payload trust
 */
class UnsafeJWTTrust extends DataFlow::PropRead {
  UnsafeJWTTrust() {
    exists(DataFlow::CallNode decode |
      decode.getCalleeName() in ["decode", "verify"] and
      decode = DataFlow::moduleMember("jsonwebtoken", _).getACall() and
      this.getBase() = decode and
      this.getPropertyName() in ["role", "admin", "permissions"] and
      // Not checking signature
      not exists(DataFlow::CallNode verify |
        verify.getCalleeName() = "verify" and
        verify.getArgument(1).asExpr() instanceof Expr // Has secret
      )
    )
  }
}

from DataFlow::Node vuln, string message
where
  (vuln instanceof UnsafeRoleAssignment and
   message = "User role/permission can be manipulated through request parameters") or
  (vuln instanceof MassAssignment and
   message = "Mass assignment vulnerability allows unauthorized property modification") or
  (exists(PrivilegeEscalation pe |
     vuln.asExpr() = pe and
     message = "Authorization bypass through " + pe.getCheckType())) or
  (vuln instanceof UnsafeJWTTrust and
   message = "JWT payload trusted without signature verification")
select vuln, message
