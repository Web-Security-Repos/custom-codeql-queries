/**
 * @name Django Raw SQL Query Injection
 * @description Detects potentially unsafe raw SQL queries in Django that may be vulnerable to SQL injection
 * @kind path-problem
 * @problem.severity error
 * @security-severity 8.9
 * @precision high
 * @id py/django-raw-sql-injection
 * @tags security
 *       external/cwe/cwe-89
 *       django
 *       sql-injection
 */

import python
import semmle.python.security.dataflow.SqlInjection
import DataFlow::PathGraph

/**
 * Django raw SQL sinks
 */
class DjangoRawSqlSink extends SqlInjection::Sink {
  DjangoRawSqlSink() {
    exists(MethodCallNode call |
      // Model.objects.raw()
      call.getMethodName() = "raw" and
      call.getObject().getMethodName() = "objects" and
      this = call.getArg(0)
    ) or
    exists(FunctionCall call |
      // cursor.execute()
      call.getFunc().(AttributeAccess).getName() = "execute" and
      exists(MethodCallNode conn |
        conn.getMethodName() = "cursor" and
        conn.getObject().getMethodName() = "connection"
      ) and
      this.asCfgNode() = call.getArg(0).getAFlowNode()
    )
  }
}

/**
 * Taint configuration for Django SQL injection
 */
class DjangoSqlInjectionConfig extends TaintTracking::Configuration {
  DjangoSqlInjectionConfig() { this = "DjangoSqlInjectionConfig" }
  
  override predicate isSource(DataFlow::Node source) {
    source instanceof RemoteFlowSource
  }
  
  override predicate isSink(DataFlow::Node sink) {
    sink instanceof DjangoRawSqlSink
  }
  
  override predicate isSanitizer(DataFlow::Node node) {
    // Django ORM query methods are safe
    exists(MethodCallNode call |
      call.getMethodName() in ["filter", "exclude", "get", "create", "update"] and
      node = call.getArg(_)
    )
  }
}

from DjangoSqlInjectionConfig cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where cfg.hasFlowPath(source, sink)
select sink.getNode(), source, sink,
  "Raw SQL query constructed from user input $@", source.getNode(), "here"
