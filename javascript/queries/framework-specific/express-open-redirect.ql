/**
 * @name Open Redirect in Express Application
 * @description Detects unvalidated redirects in Express applications that could lead to open redirect vulnerabilities
 * @kind path-problem
 * @problem.severity error
 * @security-severity 6.1
 * @precision high
 * @id js/express-open-redirect
 * @tags security
 *       external/cwe/cwe-601
 *       express
 *       redirect
 */

import javascript
import semmle.javascript.security.dataflow.RemoteFlowSources
import DataFlow::PathGraph

/**
 * Taint tracking configuration for open redirects
 */
class OpenRedirectConfig extends TaintTracking::Configuration {
  OpenRedirectConfig() { this = "OpenRedirectConfig" }
  
  override predicate isSource(DataFlow::Node source) {
    source instanceof RemoteFlowSource
  }
  
  override predicate isSink(DataFlow::Node sink) {
    // res.redirect() calls
    exists(DataFlow::MethodCallNode call |
      call.getMethodName() = "redirect" and
      call.getReceiver().asExpr().(VarAccess).getName() = "res" and
      sink = call.getArgument(0)
    )
  }
  
  override predicate isSanitizer(DataFlow::Node node) {
    // URL validation patterns
    exists(DataFlow::MethodCallNode call |
      call.getMethodName() = ["startsWith", "includes", "indexOf", "match"] and
      call.getReceiver() = node
    ) or
    // Whitelist checking
    exists(DataFlow::ArrayLiteralNode whitelist |
      whitelist.getAnElement().getStringValue() instanceof string and
      node = DataFlow::globalVarRef(whitelist.getALocalSource().getAPropertyWrite().getPropertyName())
    )
  }
}

from OpenRedirectConfig cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where cfg.hasFlowPath(source, sink)
select sink.getNode(), source, sink,
  "Unvalidated redirect using user input from $@", source.getNode(), "this source"
