/**
 * @name Hardcoded JWT Secret
 * @description Detects hardcoded secrets used for JWT signing operations
 * @kind problem
 * @problem.severity error
 * @security-severity 8.5
 * @precision high
 * @id js/hardcoded-jwt-secret
 * @tags security
 *       external/cwe/cwe-798
 *       external/cwe/cwe-321
 *       jwt
 *       authentication
 */

import javascript
import semmle.javascript.security.dataflow.HardcodedCredentialsCustomizations

/**
 * Identifies JWT signing operations
 */
class JWTSignOperation extends DataFlow::CallNode {
  JWTSignOperation() {
    // jsonwebtoken library
    this = DataFlow::moduleMember("jsonwebtoken", "sign").getACall() or
    // jose library
    this = DataFlow::moduleMember("jose", ["SignJWT", "signJWT"]).getACall() or
    // node-jsonwebtoken
    this = DataFlow::moduleImport("jwt-simple").getAMemberCall("encode")
  }
  
  DataFlow::Node getSecretArgument() {
    // For jsonwebtoken.sign(payload, secret, ...)
    result = this.getArgument(1)
  }
}

/**
 * Identifies hardcoded string literals that look like secrets
 */
class HardcodedJWTSecret extends DataFlow::Node {
  HardcodedJWTSecret() {
    exists(string value |
      this.asExpr() instanceof ConstantString and
      value = this.asExpr().(ConstantString).getStringValue() and
      (
        // Not an environment variable reference
        not value.regexpMatch("process\\.env\\..*") and
        // Not a config reference
        not value.regexpMatch("config\\..*") and
        // Has sufficient entropy (not a simple word)
        value.length() > 10 and
        // Not a placeholder
        not value.regexpMatch(".*(SECRET|KEY|PLACEHOLDER|CHANGE|EXAMPLE).*")
      )
    )
  }
}

from JWTSignOperation jwtOp, HardcodedJWTSecret secret
where 
  DataFlow::localFlow(secret, jwtOp.getSecretArgument())
select secret, "Hardcoded JWT secret: '" + secret.asExpr().(ConstantString).getStringValue() + "' is used for signing tokens"
