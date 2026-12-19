import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { fetchCsafStatements, type CsafDocumentStatements } from "../api/csaf";
import { useI18n } from "../i18n/context";
import { ExternalLink } from "../ui/primitives";
import { formatDateOnly } from "../utils/dateFormat";
import { commonFix, csafStatusLabel, csafVersions, sortStatements } from "../utils/csafStatements";

const SHOWN = 6;

/**
 * What vendors' CSAF advisories say about this vulnerability, product by product.
 * Renders nothing when no CSAF source names it.
 */
export const CsafStatementsBlock = ({ vulnId }: { vulnId: string }) => {
  const { t } = useI18n();
  const [documents, setDocuments] = useState<CsafDocumentStatements[]>([]);
  const [open, setOpen] = useState<Record<string, boolean>>({});

  useEffect(() => {
    let cancelled = false;
    setDocuments([]);
    fetchCsafStatements(vulnId)
      .then((answer) => {
        if (!cancelled) setDocuments(answer.documents);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [vulnId]);

  if (documents.length === 0) return null;

  return (
    <section className="vulnerability-detail-csaf" aria-labelledby="csaf-statements-title">
      <div className="vulnerability-detail-callout-head">
        <h2 id="csaf-statements-title">{t("Vendor statements (CSAF)", "Herstelleraussagen (CSAF)")}</h2>
      </div>
      <ul className="csaf-documents">
        {documents.map((doc) => {
          const statements = sortStatements(doc.statements);
          const expanded = open[doc.docId] ?? false;
          const shown = expanded ? statements : statements.slice(0, SHOWN);
          const shared = commonFix(statements);
          return (
            <li key={doc.docId} className="csaf-document">
              <div className="csaf-document-head">
                <strong>{doc.publisher}</strong>
                {doc.url ? (
                  <ExternalLink href={doc.url} className="mono">{doc.trackingId}</ExternalLink>
                ) : (
                  <span className="mono">{doc.trackingId}</span>
                )}
                {doc.currentRelease && <span className="csaf-document-date">{formatDateOnly(doc.currentRelease)}</span>}
              </div>
              <p className="csaf-document-title">{doc.title}</p>
              {shared && (
                <p className="csaf-document-fix">
                  {t("Fix: ", "Behebung: ")}
                  {shared}
                </p>
              )}
              <ul className="csaf-statements">
                {shown.map((statement, index) => {
                  const versions = csafVersions(statement);
                  return (
                    <li key={`${statement.product}-${statement.status}-${index}`} className={`csaf-statement is-${statement.status}`}>
                      <span className="csaf-statement-status">{csafStatusLabel(statement.status, t)}</span>
                      <span className="csaf-statement-product">
                        {statement.product}
                        {versions && <span className="mono"> {versions}</span>}
                        {statement.fix && !shared && (
                          <span className="csaf-statement-fix">
                            {t("Fix: ", "Behebung: ")}
                            {statement.fix}
                          </span>
                        )}
                      </span>
                      {statement.inventory.length > 0 && (
                        <span className="csaf-statement-inventory">
                          {statement.inventory.map((item) => (
                            <Link key={item.itemId} to="/inventory" className="chip">
                              {t("your", "Ihr")} {item.name} {item.version}
                            </Link>
                          ))}
                        </span>
                      )}
                    </li>
                  );
                })}
              </ul>
              {statements.length > SHOWN && (
                <button type="button" className="btn btn-secondary csaf-more" onClick={() => setOpen({ ...open, [doc.docId]: !expanded })}>
                  {expanded ? t("Show fewer", "Weniger zeigen") : t(`Show all ${statements.length}`, `Alle ${statements.length} zeigen`)}
                </button>
              )}
              {expanded && doc.more > 0 && (
                <p className="csaf-document-more">
                  {t(`${doc.more} more products in the advisory.`, `${doc.more} weitere Produkte im Advisory.`)}
                </p>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
};
