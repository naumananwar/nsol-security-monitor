import { useCallback, useEffect, useRef, useState } from '@wordpress/element';
import { errorMessage } from './api';

export interface ApiState< T > {
	data: T | null;
	error: string | null;
	loading: boolean;
	reload: () => void;
}

/**
 * Fetch on mount (and when deps change). Ignores responses from stale calls.
 */
export function useApi< T >( fetcher: () => Promise< T >, deps: unknown[] = [] ): ApiState< T > {
	const [ data, setData ] = useState< T | null >( null );
	const [ error, setError ] = useState< string | null >( null );
	const [ loading, setLoading ] = useState( true );
	const callId = useRef( 0 );

	// eslint-disable-next-line react-hooks/exhaustive-deps
	const run = useCallback( fetcher, deps );

	const load = useCallback( () => {
		const id = ++callId.current;
		setLoading( true );
		setError( null );
		run()
			.then( ( result ) => {
				if ( id === callId.current ) {
					setData( result );
				}
			} )
			.catch( ( err: unknown ) => {
				if ( id === callId.current ) {
					setError( errorMessage( err ) );
				}
			} )
			.finally( () => {
				if ( id === callId.current ) {
					setLoading( false );
				}
			} );
	}, [ run ] );

	useEffect( () => {
		load();
	}, [ load ] );

	return { data, error, loading, reload: load };
}
