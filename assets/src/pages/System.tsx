import { __ } from '@wordpress/i18n';
import { api } from '../lib/api';
import { formatDateTime } from '../lib/format';
import { useApi } from '../lib/useApi';
import { AddonsCard } from '../components/addons';
import { Button, Card, ErrorState, InfoTip, LoadingState, PageHeader, StatusDot } from '../components/ui';

export function System() {
	const { data, error, loading, reload } = useApi( api.system );

	if ( loading && ! data ) {
		return <LoadingState label={ __( 'Running diagnostics…', 'nsol-security-monitor' ) } />;
	}
	if ( error || ! data ) {
		return <ErrorState message={ error ?? '' } onRetry={ reload } />;
	}

	return (
		<>
			<PageHeader
				title={ __( 'Diagnostics', 'nsol-security-monitor' ) }
				description={ __( 'What this server allows NSOL Security Monitor to do. Secrets and full server paths are never shown.', 'nsol-security-monitor' ) }
				actions={
					<Button variant="ghost" onClick={ reload } busy={ loading }>
						{ __( 'Re-check', 'nsol-security-monitor' ) }
					</Button>
				}
			/>
			<div className="nsolsm-grid nsolsm-grid--2">
				<AddonsCard />
				{ data.groups.map( ( group ) => (
					<Card key={ group.group } title={ group.group } flush>
						<table className="nsolsm-table nsolsm-table--kv">
							<tbody>
								{ group.items.map( ( item ) => (
									<tr key={ item.id }>
										<th scope="row">
											{ item.label }
											{ item.help && <InfoTip text={ item.help } /> }
										</th>
										<td>
											<span className="nsolsm-kv-value">
												<StatusDot status={ item.status } />
												{ /^\d{4}-\d{2}-\d{2}T/.test( item.value ) ? formatDateTime( item.value ) : item.value }
											</span>
										</td>
									</tr>
								) ) }
							</tbody>
						</table>
					</Card>
				) ) }
			</div>
		</>
	);
}
