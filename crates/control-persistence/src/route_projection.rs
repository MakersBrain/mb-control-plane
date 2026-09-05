use serde_json::Value;

use super::WorkshopTransaction;

/// Load the routable custom hostnames visible to one workshop transaction.
pub async fn routable_custom_hostnames(
    transaction: &mut WorkshopTransaction<'_>,
) -> Result<Value, sqlx::Error> {
    sqlx::query_scalar::<_, Value>(
        "select coalesce(jsonb_agg(jsonb_build_object(
                    'hostname',hostname,'canonical',canonical) order by hostname),'[]'::jsonb)
           from control.webshop_domains
          where workshop_id=$1 and state in ('testing','active') and desired_state='active'",
    )
    .bind(transaction.workshop_id())
    .fetch_one(&mut **transaction)
    .await
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use super::*;

    #[test]
    fn routable_hostname_loader_requires_a_workshop_transaction_capability() {
        fn invoke<'borrow, 'connection>(
            transaction: &'borrow mut WorkshopTransaction<'connection>,
        ) -> impl Future<Output = Result<Value, sqlx::Error>> + 'borrow {
            routable_custom_hostnames(transaction)
        }

        let _compiler_checked_capability = invoke;
    }
}
