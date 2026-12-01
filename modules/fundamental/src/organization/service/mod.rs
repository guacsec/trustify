use crate::{
    Error,
    advisory::model::AdvisoryHead,
    organization::model::{OrganizationDetails, OrganizationSummary},
};
use sea_orm::{ConnectionTrait, EntityTrait, ModelTrait, QueryOrder};
use trustify_common::{
    db::{
        limiter::{LimitedResult, LimiterTrait},
        pagination_cache::PaginationCache,
        query::{Filtering, Query},
    },
    model::{PaginatedResults, Pagination},
};
use trustify_entity::{advisory, organization};
use uuid::Uuid;

pub struct OrganizationService {
    cache: PaginationCache,
}

impl OrganizationService {
    pub fn new(cache: PaginationCache) -> Self {
        Self { cache }
    }

    pub async fn fetch_organizations<C: ConnectionTrait>(
        &self,
        search: Query,
        paginated: impl Pagination,
        connection: &C,
    ) -> Result<PaginatedResults<OrganizationSummary>, Error> {
        let limiter = organization::Entity::find().filtering(search)?.limiting(
            connection,
            paginated,
            &self.cache,
        )?;

        let LimitedResult { items, total } = limiter.fetch().await?;
        let total = total.requested(paginated.total()).await?;

        Ok(PaginatedResults {
            total,
            items: OrganizationSummary::from_entities(&items),
        })
    }
    pub async fn fetch_organization<C: ConnectionTrait>(
        &self,
        id: Uuid,
        connection: &C,
    ) -> Result<Option<OrganizationDetails>, Error> {
        if let Some(organization) = self.find_organization(id, connection).await? {
            Ok(Some(
                OrganizationDetails::from_entity(&organization, connection).await?,
            ))
        } else {
            Ok(None)
        }
    }

    pub async fn find_organization<C: ConnectionTrait>(
        &self,
        id: Uuid,
        connection: &C,
    ) -> Result<Option<organization::Model>, Error> {
        Ok(organization::Entity::find_by_id(id).one(connection).await?)
    }

    pub async fn fetch_advisories<C: ConnectionTrait>(
        &self,
        id: Uuid,
        paginated: impl Pagination,
        connection: &C,
    ) -> Result<Option<PaginatedResults<AdvisoryHead>>, Error> {
        let Some(organization) = self.find_organization(id, connection).await? else {
            return Ok(None);
        };
        let limiter = organization
            .find_related(advisory::Entity)
            .order_by_asc(advisory::Column::Id)
            .limiting(connection, paginated, &self.cache)?;
        let page = PaginatedResults::<advisory::Model>::new(limiter, paginated).await?;
        Ok(Some(PaginatedResults {
            items: AdvisoryHead::from_entities(&page.items, connection).await?,
            total: page.total,
        }))
    }
}

#[cfg(test)]
mod test;
